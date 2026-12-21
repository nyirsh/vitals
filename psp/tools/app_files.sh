#!/bin/sh
# app_files.h for vitals-app/install_psp.c: each staged install/ file's size, which the installer
# checks the app's files against before it changes anything. Usage: app_files.sh <folder> <name>...
set -e
folder=$1
shift
echo "/* Made by tools/app_files.sh from the staged install/ files: each one's size */"
echo "static const AppFile app_files[] = {"
for name in "$@"; do
	size=$(wc -c < "$folder/$name")
	echo "	{\"$name\", ${size}ul},"
done
echo "};"
