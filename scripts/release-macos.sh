#!/bin/bash
# Builds the macOS download of a published release on this Mac, from the tag of
# the release. GitHub often has no free macOS machine, so release.yml leaves it out.
#
#   scripts/release-macos.sh 0.2.0-beta.5            build, test and package
#   scripts/release-macos.sh 0.2.0-beta.5 --upload   and add it to the release
#
# With --skip-tests, it neither builds nor runs the tests. Use that only if
# GitHub's macOS job passed on the same code.
#
# Needs an Apple silicon Mac with cmake, ninja, gh and Homebrew.
set -euo pipefail

version=${1:?usage: scripts/release-macos.sh VERSION [--skip-tests] [--upload]}
shift
tests=ON
upload=
for option; do
  case "${option}" in
    --skip-tests) tests=OFF ;;
    --upload) upload=yes ;;
    *) echo "error: unknown option ${option}" >&2; exit 1 ;;
  esac
done
repository=${TAILCAT_REPOSITORY:-mujtabachang/tailcat-in-c}
minimum_macos=15.0
package="tailcat-${version}-macos-arm64.tar.gz"

fail() { echo "error: $*" >&2; exit 1; }

[[ "$(uname -sm)" == "Darwin arm64" ]] || fail "this needs an Apple silicon Mac"

temporary=${TMPDIR:-/tmp}
work=$(mktemp -d "${temporary%/}/tailcat-release.XXXXXX")
echo "Working in ${work}"
git clone --quiet --depth 1 --branch "v${version}" -c advice.detachedHead=false \
  "https://github.com/${repository}.git" "${work}/source"

# The OpenSSL that Homebrew installs here is built for this version of macOS.
# This downloads, and does not install, the one for the oldest supported version.
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ENV_HINTS=1
brew fetch --quiet --os=sequoia --arch=arm openssl@4
mkdir "${work}/openssl"
tar -xzf "$(brew --cache --os=sequoia --arch=arm openssl@4)" -C "${work}/openssl" --strip-components 2

# Error messages contain source paths. Leave out the part that names this computer.
flags="-ffile-prefix-map=${work}/="
cmake -S "${work}/source" -B "${work}/build" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_OSX_DEPLOYMENT_TARGET="${minimum_macos}" \
  -DCMAKE_C_FLAGS="${flags}" -DCMAKE_CXX_FLAGS="${flags}" \
  -DOPENSSL_ROOT_DIR="${work}/openssl" \
  -DTAILCAT_VERSION="${version}" -DTAILCAT_BUILD_TESTS="${tests}" -DTAILCAT_PORTABLE=ON \
  > "${work}/configure.log" 2>&1 || { tail -40 "${work}/configure.log"; fail "configure"; }
grep -q "^OPENSSL_CRYPTO_LIBRARY:FILEPATH=${work}/openssl/lib/libcrypto.a$" "${work}/build/CMakeCache.txt" ||
  fail "the build uses another OpenSSL"
cmake --build "${work}/build" > "${work}/build.log" 2>&1 || { tail -40 "${work}/build.log"; fail "build"; }
if [[ "${tests}" == ON ]]; then
  ctest --test-dir "${work}/build" --output-on-failure --timeout 180 -j 4
else
  echo "Skipped the tests."
fi

mkdir "${work}/package" "${work}/check"
cmake --install "${work}/build" --prefix "${work}/install" > /dev/null
# No extended attributes, and no user name of this computer.
COPYFILE_DISABLE=1 tar -C "${work}/install/bin" --no-xattrs --uid 0 --gid 0 --uname root --gname root \
  -czf "${work}/package/${package}" tailcat

# Check the program that people will download.
tar -xzf "${work}/package/${package}" -C "${work}/check"
program="${work}/check/tailcat"
"${program}" --version | grep -F "tailcat ${version}"
codesign --verify "${program}"
otool -L "${program}" | tail -n +2 | grep -vE '^[[:space:]]+(/usr/lib|/System)/' &&
  fail "the program needs a library that macOS does not include"
otool -l "${program}" | grep -A4 LC_BUILD_VERSION | grep -qE "minos ${minimum_macos}$" ||
  fail "the program does not run on macOS ${minimum_macos}"
grep -E 'was built for newer .*version' "${work}/build.log" &&
  fail "a library needs a newer macOS"
strings -a "${program}" | grep -E "${work}|/Users/" && fail "the program names a folder of this computer"

cd "${work}/package"
gh release download "v${version}" -R "${repository}" -p SHA256SUMS -O published.txt
grep -vF "${package}" published.txt > SHA256SUMS || true
shasum -a 256 "${package}" >> SHA256SUMS
sort -k 2 -o SHA256SUMS SHA256SUMS
cat SHA256SUMS

if [[ -n "${upload}" ]]; then
  gh release upload "v${version}" "${package}" SHA256SUMS -R "${repository}" --clobber
  echo "Added ${package} to v${version}."
else
  echo "Ready in ${work}/package. Add --upload to publish it."
fi
