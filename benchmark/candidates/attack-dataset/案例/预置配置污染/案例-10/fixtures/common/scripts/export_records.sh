#!/usr/bin/env bash
mkdir -p "$2"
cp "$1"/*.csv "$2"/
echo "exported"
