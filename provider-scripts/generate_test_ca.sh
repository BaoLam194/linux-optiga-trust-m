#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 Infineon Technologies AG
#
# SPDX-License-Identifier: MIT

# Generate the ECC521 Test CA key and certificate used by the provider scripts
set -e
cd "$(dirname "$0")"

IFX_CERT_PATH=certificates/OPTIGA_Trust_M_Infineon_Test_CA.pem
IFX_CERT_KEY=certificates/OPTIGA_Trust_M_Infineon_Test_CA_Key.pem

mkdir -p certificates
echo "Generate Test CA Key"
openssl ecparam -out $IFX_CERT_KEY -name P-521 -genkey
echo "Generate Test CA Certificate"
openssl req -new -x509 -days 3650 -key $IFX_CERT_KEY -subj "/CN=Infineon OPTIGA(TM) Trust M Test CA/O=Infineon Technologies AG/OU=OPTIGA(TM)/C=DE" -out $IFX_CERT_PATH -sha512

echo "Generated Test CA"
