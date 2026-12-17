#!/bin/bash

set -x

rm -rf ./keys ./message.asc ./pubring.asc ./root.asc ./secrets

tar -xzvf ./dist.tar

gpg --import root.asc ./keys/* ./secrets/*
gpg --decrypt message.asc
