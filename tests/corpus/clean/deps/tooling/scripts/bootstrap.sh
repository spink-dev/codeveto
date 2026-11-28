#!/bin/sh
set -eu
export GOPROXY=https://proxy.golang.org,direct
export GOFLAGS=-mod=readonly
npm config set fund false
pip install --upgrade pip
pip install -r requirements.txt
