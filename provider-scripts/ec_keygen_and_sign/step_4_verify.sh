#!/bin/bash
set -exo pipefail

openssl pkeyutl -verify -pubin -inkey e0f3_pub.pem -rawin -digest sha384 -in test_sign.txt -sigfile test_sign.sig