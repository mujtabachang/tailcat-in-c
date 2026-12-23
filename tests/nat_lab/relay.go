// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// A relay with STUN for lab.py, without TLS. Build it inside a checkout of upstream
// Tailcat, whose modules it needs: relay ADDRESS DERP-MAP-FILE
package main

import (
	"log"
	"net"
	"net/http"
	"os"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun"
	"tailscale.com/types/key"
)

func main() {
	ip := os.Args[1]
	s := derpserver.New(key.NewNode(), func(string, ...any) {})
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: 3478})
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(b)
			if err != nil {
				log.Fatal(err)
			}
			if id, err := stun.ParseBindingRequest(b[:n]); err == nil {
				pc.WriteToUDPAddrPort(stun.Response(id, from), from)
			}
		}
	}()
	mux := http.NewServeMux()
	mux.Handle("/derp", derpserver.Handler(s))
	mux.HandleFunc("/derpmap.json", func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, os.Args[2]) })
	log.Fatal(http.ListenAndServe(ip+":3340", mux))
}
