#!/bin/sh
# Build a signed apt repository from a directory of packages.
# Usage: apt-repo.sh PACKAGE_DIR OUTPUT_DIR
# The only secret key that gpg knows about signs it.
set -eu

packages=$1
out=$2
suite=$out/dists/stable

mkdir -p "$out/pool" "$suite/main/binary-amd64"
cp "$packages"/*.deb "$out/pool/"
(cd "$out" && apt-ftparchive packages pool) > "$suite/main/binary-amd64/Packages"
gzip -9nk "$suite/main/binary-amd64/Packages"
# Written outside the suite, or it would list itself.
apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=countersign \
    -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable \
    -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Architectures=amd64 \
    release "$suite" > "$out/Release"
mv "$out/Release" "$suite/Release"
gpg --batch --armor --detach-sign --output "$suite/Release.gpg" "$suite/Release"
gpg --batch --clearsign --output "$suite/InRelease" "$suite/Release"
gpg --batch --armor --export > "$out/countersign.asc"
