#!/bin/bash

# Generate all required keys for the in-toto demo
echo "Generating RSA key pairs for in-toto demo..."

# Generate owner key pair
openssl genrsa -out keys/owner 2048
openssl rsa -in keys/owner -pubout -out keys/owner.pub

# Generate build key pair 
openssl genrsa -out keys/build 2048
openssl rsa -in keys/build -pubout -out keys/build.pub

# Generate test key pair
openssl genrsa -out keys/test 2048
openssl rsa -in keys/test -pubout -out keys/test.pub

# Generate package key pair
openssl genrsa -out keys/package 2048
openssl rsa -in keys/package -pubout -out keys/package.pub

echo "All key pairs generated successfully!"
echo "Private keys: owner, build, test, package"
echo "Public keys: owner.pub, build.pub, test.pub, package.pub"