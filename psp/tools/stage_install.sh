#!/bin/sh
# What the app installs, into build/vitals/install/ (vitals-app/install_psp.c), from psp/, before the
# app is built, which records each file's size: the boot plugin and vitals_dns.prx, each level's
# libssl and libhttp, Sony's CA list from 6.61 as Sony ships it (libssl reads it from
# ms0:/vitals/system/: flash0's is closed to a user module), Mozilla's bundle (the other consoles',
# ../shared/assets) and the PSP's example lists
set -e
out=build/vitals/install
mkdir -p "$out"
cp vitals-boot/vitals_boot.prx vitals-dns/vitals_dns.prx "$out/"
cp vitals-ssl/obj/debug0/libssl.prx vitals-http/obj/debug0/libhttp.prx "$out/"
for level in 1 2; do
	cp "vitals-ssl/obj/debug$level/libssl.prx" "$out/libssl-debug$level.prx"
	cp "vitals-http/obj/debug$level/libhttp.prx" "$out/libhttp-debug$level.prx"
done
cp vitals-app/assets/sony-certs.pem vitals-app/assets/redirects.txt vitals-app/assets/dns.txt "$out/"
cp ../shared/assets/mozilla-certs.pem "$out/"
