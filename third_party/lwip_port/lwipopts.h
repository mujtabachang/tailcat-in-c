#pragma once

/* Tailcat runs one lwIP instance entirely in-process without an OS networking
 * thread. Tailcat's peer network is IPv6-only; host-side forwarding can still
 * target IPv4 using normal host sockets outside this userspace stack.
 */
#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0

#define LWIP_IPV4 0
#define LWIP_IPV6 1
#define LWIP_TCP 1
#define LWIP_UDP 1
#define LWIP_RAW 1
#define LWIP_ICMP 0
#define LWIP_ICMP6 1

/* lwIP's IPv6 reassembly helper contains a pointer and therefore does not fit
 * in the 8-byte IPv6 fragment-header scratch area on 64-bit targets. Keeping
 * reassembly enabled requires a copied fragment header; without this lwIP
 * asserts from ip6_reass_tmr() shortly after startup.
 */
#define IPV6_FRAG_COPYHEADER 1
/* Fragments waiting for the rest of their datagram, for all datagrams together.
 * The largest UDP datagram needs 54.
 */
#define IP_REASS_MAX_PBUFS 128

/* Tailcat's virtual interface carries raw IP packets, never Ethernet frames.
 * Disable every Ethernet/ARP-dependent feature so the raw-IP netif does not
 * pull in an unused L2 implementation.
 */
#define LWIP_ETHERNET 0
#define LWIP_ARP 0
#define PPPOE_SUPPORT 0
#define LWIP_IGMP 0
#define LWIP_SINGLE_NETIF 1
#define LWIP_IPV6_SCOPES 0

#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_DNS 0
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_IPV6_DHCP6 0
#define LWIP_IPV6_MLD 0

#define MEM_ALIGNMENT 8
/* Shared by all clients of a server. Each forwarded connection also takes a
 * host socket and a thread; see initialize_platform() for the file limit. */
#define MEMP_NUM_TCP_PCB 256
#define MEMP_NUM_TCP_PCB_LISTEN 16
/* A client uses one for each local program that sends through forward. */
#define MEMP_NUM_UDP_PCB 288
#define TCP_MSS 1280

/* One stream moves at most one window per round trip, and relayed paths can
 * have round trips of several hundred milliseconds. Windows above 64 KiB need
 * RFC 7323 scaling; peers that do not offer it fall back to 64 KiB.
 */
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 4
#define TCP_WND (512 * 1024)
/* Report out-of-order data so that gVisor peers resend only what was lost. */
#define LWIP_TCP_SACK_OUT 1
#define TCP_SND_BUF (512 * 1024)
#define TCP_SND_QUEUELEN (2 * (TCP_SND_BUF / TCP_MSS) + 2)
/* The default, half of TCP_SND_BUF, does not fit lwIP's 16-bit limit. */
#define TCP_SNDLOWAT (32 * 1024)

/* Memory stays bounded as follows:
 *  - Unsent and unacknowledged data comes from malloc, at most TCP_SND_BUF for
 *    each of the MEMP_NUM_TCP_PCB connections, so an idle stack costs nothing
 *    and one stalled connection cannot starve the others.
 *  - Received packets come from the fixed pbuf pool. Only out-of-order data
 *    stays there; when the pool runs dry lwIP discards that data and the
 *    sender retransmits it. TCP_WND must fit in the pool.
 *  - In-order data waits in LwipTcpStream, at most TCP_WND per connection,
 *    because the window reopens only as the application reads.
 */
#define MEM_LIBC_MALLOC 1
#define PBUF_POOL_SIZE 1024
#define MEMP_NUM_TCP_SEG 32768

#define LWIP_CHECKSUM_CTRL_PER_NETIF 0
#define CHECKSUM_GEN_UDP 1
#define CHECKSUM_GEN_TCP 1
#define CHECKSUM_CHECK_UDP 1
#define CHECKSUM_CHECK_TCP 1

#define LWIP_STATS 0
#define LWIP_DEBUG 0
