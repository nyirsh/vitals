#!/bin/sh
# What the app installs, into build/vitals/install/ (vitals-app/install_psp.c), from psp/, before the
# app is built, which records each file's size: the boot plugin and vitals_dns.prx, libssl of each
# crypto variant at each level (libssl<-variant><-debug<level>>.prx: libssl.prx, libssl-pq.prx,
# libssl-full-debug1.prx, libssl-full-pq-debug2.prx...) and libhttp at each level, Sony's CA list from
# 6.61 as Sony ships it (libssl reads it from ms0:/vitals/system/: flash0's is closed to a user
# module), Mozilla's bundle (the other consoles', ../shared/assets) and the PSP's example lists
set -e
out=build/vitals/install
mkdir -p "$out"
cp -p vitals-boot/vitals_boot.prx vitals-dns/vitals_dns.prx "$out/"
for variant in "" pq full full-pq; do
	for level in 0 1 2; do
		suffix=${variant:+-$variant}
		[ "$level" = 0 ] || suffix="$suffix-debug$level"
		cp -p "vitals-ssl/obj/${variant:+$variant-}debug$level/libssl.prx" "$out/libssl$suffix.prx"
	done
done
cp -p vitals-http/obj/debug0/libhttp.prx "$out/"
for level in 1 2; do
	cp -p "vitals-http/obj/debug$level/libhttp.prx" "$out/libhttp-debug$level.prx"
done
cp -p vitals-app/assets/sony-certs.pem vitals-app/assets/redirects.txt vitals-app/assets/dns.txt "$out/"
cp -p ../shared/assets/mozilla-certs.pem "$out/"
