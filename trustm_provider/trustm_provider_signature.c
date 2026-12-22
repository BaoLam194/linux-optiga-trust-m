/*
 * SPDX-FileCopyrightText: 2025 Infineon Technologies AG
 *
 * SPDX-License-Identifier: MIT
 */

#include <string.h>

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "trustm_provider_common.h"
#include "trustm_key_helper.h"

typedef struct trustm_signature_ctx_str {
    const OSSL_CORE_HANDLE *core;
    OSSL_LIB_CTX *md_libctx;

    optiga_crypt_t *me_crypt;
    optiga_util_t *me_util;

    // for digest operation, hashed on the host via EVP
    EVP_MD *md;
    EVP_MD_CTX *mdctx;
    size_t md_size;
    unsigned char digest[EVP_MAX_MD_SIZE];

    // for RSA sign
    trustm_rsa_key_t *trustm_rsa_key;
    optiga_rsa_signature_scheme_t rsa_sign_scheme;

    // for EC sign
    trustm_ec_key_t *trustm_ec_key;

} trustm_signature_ctx_t;


// mutual for both rsa and ecc
static OSSL_FUNC_signature_newctx_fn trustm_signature_newctx;
static OSSL_FUNC_signature_freectx_fn trustm_signature_freectx;
static OSSL_FUNC_signature_dupctx_fn trustm_signature_dupctx;

static OSSL_FUNC_signature_get_ctx_params_fn trustm_signature_get_ctx_params;
static OSSL_FUNC_signature_gettable_ctx_params_fn trustm_signature_gettable_ctx_params;
//

// rsa signature function declaration
static OSSL_FUNC_signature_sign_init_fn trustm_rsa_signature_sign_init;
static OSSL_FUNC_signature_sign_fn trustm_rsa_signature_sign;

static OSSL_FUNC_signature_digest_sign_init_fn trustm_rsa_signature_digest_init;
static OSSL_FUNC_signature_digest_sign_update_fn trustm_rsa_signature_digest_update;
static OSSL_FUNC_signature_digest_sign_final_fn trustm_rsa_signature_digest_sign_final;
static OSSL_FUNC_signature_digest_sign_fn trustm_rsa_signature_digest_sign;

static OSSL_FUNC_signature_digest_verify_final_fn trustm_rsa_signature_digest_verify_final;

static OSSL_FUNC_signature_set_ctx_params_fn trustm_rsa_signature_set_ctx_params;
static OSSL_FUNC_signature_settable_ctx_params_fn trustm_rsa_signature_settable_ctx_params;

// ec signature function declaration
static OSSL_FUNC_signature_sign_init_fn trustm_ecdsa_signature_sign_init;
static OSSL_FUNC_signature_sign_fn trustm_ecdsa_signature_sign;

static OSSL_FUNC_signature_digest_sign_init_fn trustm_ecdsa_signature_digest_init;
static OSSL_FUNC_signature_digest_sign_update_fn trustm_ecdsa_signature_digest_update;
static OSSL_FUNC_signature_digest_sign_final_fn trustm_ecdsa_signature_digest_sign_final;
static OSSL_FUNC_signature_digest_sign_fn trustm_ecdsa_signature_digest_sign;

static OSSL_FUNC_signature_digest_verify_final_fn trustm_ecdsa_signature_digest_verify_final;

static OSSL_FUNC_signature_set_ctx_params_fn trustm_ecdsa_signature_set_ctx_params;
static OSSL_FUNC_signature_settable_ctx_params_fn trustm_ecdsa_signature_settable_ctx_params;


static void *trustm_signature_newctx(void *provctx, const char *proq)
{
    trustm_ctx_t *trustm_ctx = provctx;
    trustm_signature_ctx_t *trustm_signature_ctx = OPENSSL_zalloc(sizeof(trustm_signature_ctx_t));
    TRUSTM_PROVIDER_DBGFN(">");
    if (trustm_signature_ctx == NULL)
        return NULL;
    
    trustm_signature_ctx->core = trustm_ctx->core;
    trustm_signature_ctx->md_libctx = trustm_ctx->md_libctx;
    trustm_signature_ctx->me_crypt = trustm_ctx->me_crypt;
    trustm_signature_ctx->me_util = trustm_ctx->me_util;
    trustm_signature_ctx->trustm_rsa_key = NULL;
    trustm_signature_ctx->trustm_ec_key = NULL;
    TRUSTM_PROVIDER_DBGFN("<");    
    return trustm_signature_ctx;
}


static void trustm_signature_freectx(void *ctx)
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    TRUSTM_PROVIDER_DBGFN(">");
    if (trustm_signature_ctx == NULL)
        return;

    EVP_MD_CTX_free(trustm_signature_ctx->mdctx);
    EVP_MD_free(trustm_signature_ctx->md);

    OPENSSL_clear_free(trustm_signature_ctx, sizeof(trustm_signature_ctx_t));
    TRUSTM_PROVIDER_DBGFN("<");
}


static void *trustm_signature_dupctx(void *ctx)
{
    trustm_signature_ctx_t *src = ctx;
    trustm_signature_ctx_t *sctx = OPENSSL_zalloc(sizeof(trustm_signature_ctx_t));
    TRUSTM_PROVIDER_DBGFN(">");
    if (sctx == NULL)
        return NULL;

    sctx->core = src->core;
    sctx->md_libctx = src->md_libctx;
    sctx->me_crypt = src->me_crypt;
    sctx->me_util = src->me_util;
    sctx->trustm_rsa_key = src->trustm_rsa_key;
    sctx->rsa_sign_scheme = src->rsa_sign_scheme;
    sctx->trustm_ec_key = src->trustm_ec_key;

    if (src->md != NULL)
    {
        if (!EVP_MD_up_ref(src->md))
            goto error;
        sctx->md = src->md;
    }

    if (src->mdctx != NULL)
    {
        sctx->mdctx = EVP_MD_CTX_new();
        if (sctx->mdctx == NULL || !EVP_MD_CTX_copy_ex(sctx->mdctx, src->mdctx))
            goto error;
    }

    sctx->md_size = src->md_size;
    memcpy(sctx->digest, src->digest, sizeof(sctx->digest));
    TRUSTM_PROVIDER_DBGFN("<");
    return sctx;
error:
    trustm_signature_freectx(sctx);
    return NULL;
}

// Fetches the host digest and (re)starts the hash. Only SHA-2 256/384/512 are
// accepted as those are the digests Trust M can sign with.
static int trustm_signature_md_init(trustm_signature_ctx_t *trustm_signature_ctx, const char *mdname)
{
    EVP_MD *md;
    int md_size;

    md = EVP_MD_fetch(trustm_signature_ctx->md_libctx, mdname, NULL);
    if (md == NULL)
    {
        TRUSTM_PROVIDER_ERRFN("Unable to fetch digest %s\n", mdname);
        return 0;
    }

    if (!EVP_MD_is_a(md, "SHA2-256") && !EVP_MD_is_a(md, "SHA2-384")
        && !EVP_MD_is_a(md, "SHA2-512"))
    {
        TRUSTM_PROVIDER_ERRFN("Invalid hash algorithm\n");
        goto error;
    }

    md_size = EVP_MD_get_size(md);
    if (md_size <= 0)
        goto error;

    if (trustm_signature_ctx->mdctx == NULL)
    {
        trustm_signature_ctx->mdctx = EVP_MD_CTX_new();
        if (trustm_signature_ctx->mdctx == NULL)
            goto error;
    }

    if (!EVP_DigestInit_ex2(trustm_signature_ctx->mdctx, md, NULL))
    {
        TRUSTM_PROVIDER_ERRFN("Error in EVP_DigestInit_ex2\n");
        goto error;
    }

    EVP_MD_free(trustm_signature_ctx->md);
    trustm_signature_ctx->md = md;
    trustm_signature_ctx->md_size = (size_t)md_size;
    return 1;
error:
    EVP_MD_free(md);
    return 0;
}

static int rsa_signature_scheme_init(trustm_signature_ctx_t *trustm_signature_ctx, const char *mdname)
{
    if (mdname == NULL)
    {
        // default to sha256 hash
        trustm_signature_ctx->rsa_sign_scheme = OPTIGA_RSASSA_PKCS1_V15_SHA256;
        return 1;
    }

    if (!trustm_signature_md_init(trustm_signature_ctx, mdname))
        return 0;

    if (EVP_MD_is_a(trustm_signature_ctx->md, "SHA2-256"))
        trustm_signature_ctx->rsa_sign_scheme = OPTIGA_RSASSA_PKCS1_V15_SHA256;
    
    else if (EVP_MD_is_a(trustm_signature_ctx->md, "SHA2-384"))
        trustm_signature_ctx->rsa_sign_scheme = OPTIGA_RSASSA_PKCS1_V15_SHA384;

    else
        trustm_signature_ctx->rsa_sign_scheme = OPTIGA_RSASSA_PKCS1_V15_SHA512;

    return 1;
}

static int ecdsa_signature_scheme_init(trustm_signature_ctx_t *trustm_signature_ctx, const char *mdname)
{
    if (mdname == NULL)
    {
        // techincally with TrustM we can perform ECDSA without hashing
        return 1;
    }

    return trustm_signature_md_init(trustm_signature_ctx, mdname);
}

// ECDSA only uses the leftmost bytes of the digest, up to the curve order length.
// Returns 0 for an unsupported curve.
static uint8_t trustm_ecdsa_digest_length(trustm_signature_ctx_t *trustm_signature_ctx)
{
    size_t curve_len;

    switch (trustm_signature_ctx->trustm_ec_key->key_curve) {
    case OPTIGA_ECC_CURVE_NIST_P_256:
    case OPTIGA_ECC_CURVE_BRAIN_POOL_P_256R1:
        curve_len = 32;
        break;

    case OPTIGA_ECC_CURVE_NIST_P_384:
    case OPTIGA_ECC_CURVE_BRAIN_POOL_P_384R1:
        curve_len = 48;
        break;

    case OPTIGA_ECC_CURVE_BRAIN_POOL_P_512R1:
        curve_len = 64;
        break;

    case OPTIGA_ECC_CURVE_NIST_P_521:
        curve_len = 66;
        break;

    default:
        TRUSTM_PROVIDER_ERRFN("Unsupported curve\n");
        return 0;
    }

    return (uint8_t)(trustm_signature_ctx->md_size < curve_len ? trustm_signature_ctx->md_size : curve_len);
}

static int trustm_rsa_signature_sign_init(void *ctx, void *provkey, const OSSL_PARAM params[])
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    trustm_signature_ctx->trustm_rsa_key = provkey;

    return (rsa_signature_scheme_init(trustm_signature_ctx, NULL)
            && trustm_rsa_signature_set_ctx_params(trustm_signature_ctx, params));
}

static int trustm_ecdsa_signature_sign_init(void *ctx, void *provkey, const OSSL_PARAM params[])
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    trustm_signature_ctx->trustm_ec_key = provkey;

    return (ecdsa_signature_scheme_init(trustm_signature_ctx, NULL)
            && trustm_ecdsa_signature_set_ctx_params(trustm_signature_ctx, params));
}

static int trustm_rsa_signature_sign(void *ctx, unsigned char *sig, size_t *siglen, size_t sigsize,
                                    const unsigned char *tbs, size_t tbslen)
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    optiga_lib_status_t return_status;
    uint8_t temp_sig[500];
    uint16_t temp_siglen = sizeof(temp_sig);

    TRUSTM_PROVIDER_DBGFN(">");
    TRUSTM_PROVIDER_SSL_MUTEX_ACQUIRE
    trustm_signature_ctx->me_crypt = me_crypt;

    trustm_crypt_ShieldedConnection();
    optiga_lib_status = OPTIGA_LIB_BUSY;
    return_status = optiga_crypt_rsa_sign(trustm_signature_ctx->me_crypt,
                                        trustm_signature_ctx->rsa_sign_scheme,
                                        (uint8_t *)tbs,
                                        tbslen,
                                        trustm_signature_ctx->trustm_rsa_key->private_key_id,
                                        temp_sig,
                                        &temp_siglen,
                                        0x0000);
    if (OPTIGA_LIB_SUCCESS != return_status)
    {
        goto error;
    }
    // Wait until the optiga_crypt_rsa_sign operation is completed
    trustmProvider_WaitForCompletion(BUSY_WAIT_TIME_OUT);
    return_status = optiga_lib_status;

    if (return_status != OPTIGA_LIB_SUCCESS)
    {
        TRUSTM_PROVIDER_ERRFN("Error signing in trustm_rsa_signature_sign\nError code : 0x%.4X\n", return_status);
        goto error;
    }
    
    // copy signed buffer
    *siglen = temp_siglen;
    if (sig != NULL)
    {
        if (*siglen > sigsize)
        {
            TRUSTM_PROVIDER_ERRFN("Error output siglen : %d larger than sigsize : %d\n", *siglen, sigsize);
            goto error;
        }

        memcpy(sig, temp_sig, *siglen);
    }
    
	TRUSTM_PROVIDER_SSL_MUTEX_RELEASE
    TRUSTM_PROVIDER_DBGFN("<");
    return 1;
error:
    TRUSTM_PROVIDER_SSL_MUTEX_RELEASE
    return 0;
}

static int trustm_ecdsa_signature_sign(void *ctx, unsigned char *sig, size_t *siglen, size_t sigsize,
                                    const unsigned char *tbs, size_t tbslen)
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    optiga_lib_status_t return_status;

    uint8_t temp_sig[500];
    uint16_t temp_siglen = sizeof(temp_sig);
    TRUSTM_PROVIDER_DBGFN(">");

    int byte_string_offset = (trustm_signature_ctx->trustm_ec_key->key_curve == OPTIGA_ECC_CURVE_BRAIN_POOL_P_512R1
                            || trustm_signature_ctx->trustm_ec_key->key_curve == OPTIGA_ECC_CURVE_NIST_P_521) 
                              ? 3 : 2;

    TRUSTM_PROVIDER_SSL_MUTEX_ACQUIRE
    trustm_signature_ctx->me_crypt = me_crypt;

    trustm_crypt_ShieldedConnection();
    optiga_lib_status = OPTIGA_LIB_BUSY;
    return_status = optiga_crypt_ecdsa_sign(trustm_signature_ctx->me_crypt,
                                            tbs,
                                            tbslen,
                                            trustm_signature_ctx->trustm_ec_key->private_key_id,
                                            temp_sig+byte_string_offset,
                                            &temp_siglen);
    
    if (OPTIGA_LIB_SUCCESS != return_status)
    {
        TRUSTM_PROVIDER_ERRFN("Error signing in optiga_crypt_ecdsa_sign\nError code : 0x%.4X\n", return_status);
        goto error;
    }
    // Wait until the optiga_crypt_ecdsa_sign operation is completed
    trustmProvider_WaitForCompletion(BUSY_WAIT_TIME_OUT);
    return_status = optiga_lib_status;

    if (return_status != OPTIGA_LIB_SUCCESS)
    {
        TRUSTM_PROVIDER_ERRFN("Error signing in trustm_ecdsa_signature_sign\n");
        goto error;
    }

    // formatting signature to byte string
    if (byte_string_offset == 2)
    {
        temp_sig[0] = 0x30; // byte string
        temp_sig[1] = temp_siglen;
    }

    else 
    {   trustm_ecc_r_s_padding_check(temp_sig+byte_string_offset,&temp_siglen);
        temp_sig[0] = 0x30;
        temp_sig[1] = 0x81;
        temp_sig[2] = temp_siglen;
    }

    // copy signed buffer
    *siglen = temp_siglen + byte_string_offset;
    if (sig != NULL)
    {
        if (*siglen > sigsize)
        {
            TRUSTM_PROVIDER_ERRFN("Error output siglen : %d larger than sigsize : %d\n", *siglen, sigsize);
            goto error;
        }

        memcpy(sig, temp_sig, *siglen);
    }
    
	TRUSTM_PROVIDER_SSL_MUTEX_RELEASE
    TRUSTM_PROVIDER_DBGFN("<");
    return 1;
error:
    TRUSTM_PROVIDER_SSL_MUTEX_RELEASE
    return 0;
}

static int trustm_rsa_signature_digest_init(void *ctx, const char *mdname, void *provkey, const OSSL_PARAM params[])
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    trustm_signature_ctx->trustm_rsa_key = provkey;

    TRUSTM_PROVIDER_DBGFN(">");

    if (!rsa_signature_scheme_init(trustm_signature_ctx, mdname != NULL ? mdname : "SHA256"))
        return 0;

    TRUSTM_PROVIDER_DBGFN("<");
    return trustm_rsa_signature_set_ctx_params(trustm_signature_ctx, params);
}

static int trustm_ecdsa_signature_digest_init(void *ctx, const char *mdname, void *provkey, const OSSL_PARAM params[])
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    trustm_signature_ctx->trustm_ec_key = provkey;

    TRUSTM_PROVIDER_DBGFN(">");

    if (!ecdsa_signature_scheme_init(trustm_signature_ctx, mdname != NULL ? mdname : "SHA256"))
        return 0;

    TRUSTM_PROVIDER_DBGFN("<");
    return trustm_ecdsa_signature_set_ctx_params(trustm_signature_ctx, params);
}

// Shared by RSA and ECDSA
static int trustm_signature_digest_update(void *ctx, const unsigned char *data, size_t datalen)
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;

    TRUSTM_PROVIDER_DBGFN(">");
    if (trustm_signature_ctx->mdctx == NULL
        || !EVP_DigestUpdate(trustm_signature_ctx->mdctx, data, datalen))
    {
        TRUSTM_PROVIDER_ERRFN("Error in trustm_signature_digest_update\n");
        return 0;
    }

    TRUSTM_PROVIDER_DBGFN("<");
    return 1;
}

static int trustm_rsa_signature_digest_update(void *ctx, const unsigned char *data, size_t datalen)
{
    return trustm_signature_digest_update(ctx, data, datalen);
}

// Shared by RSA and ECDSA
static int trustm_signature_digest_finalize(trustm_signature_ctx_t *trustm_signature_ctx)
{
    unsigned int md_len = 0;

    if (trustm_signature_ctx->mdctx == NULL || trustm_signature_ctx->md == NULL)
    {
        TRUSTM_PROVIDER_ERRFN("Digest not initialized\n");
        return 0;
    }

    if (!EVP_DigestFinal_ex(trustm_signature_ctx->mdctx, trustm_signature_ctx->digest, &md_len))
    {
        TRUSTM_PROVIDER_ERRFN("Error in EVP_DigestFinal_ex\n");
        return 0;
    }

    trustm_signature_ctx->md_size = md_len;
    return 1;
}

static int trustm_ecdsa_signature_digest_update(void *ctx, const unsigned char *data, size_t datalen)
{
    return trustm_signature_digest_update(ctx, data, datalen);
}

static int trustm_rsa_signature_digest_sign_final(void *ctx, unsigned char *sig, size_t *siglen, size_t sigsize)
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    optiga_lib_status_t return_status;
    uint8_t digest_size;

    uint8_t temp_sig[500];
    uint16_t temp_siglen = sizeof(temp_sig);
    TRUSTM_PROVIDER_DBGFN(">");
    if (sig == NULL)
    {
        // size query only, the hash context must not be finalized here
        *siglen = temp_siglen;
        return *siglen > 0;
    }

    if (!trustm_signature_digest_finalize(trustm_signature_ctx))
        return 0;

    TRUSTM_PROVIDER_SSL_MUTEX_ACQUIRE
    trustm_signature_ctx->me_crypt = me_crypt;

    digest_size = (uint8_t)trustm_signature_ctx->md_size;

    trustm_crypt_ShieldedConnection();
    optiga_lib_status = OPTIGA_LIB_BUSY;
    return_status = optiga_crypt_rsa_sign(trustm_signature_ctx->me_crypt,
                                        trustm_signature_ctx->rsa_sign_scheme,
                                        trustm_signature_ctx->digest,
                                        digest_size,
                                        trustm_signature_ctx->trustm_rsa_key->private_key_id,
                                        temp_sig,
                                        &temp_siglen,
                                        0x0000);
    if (OPTIGA_LIB_SUCCESS != return_status)
    {
        TRUSTM_PROVIDER_ERRFN("Error in optiga_crypt_rsa_sign\nError code : 0x%.4X\n", return_status);
        goto error;
    }
    // Wait until the optiga_crypt_rsa_sign operation is completed
    trustmProvider_WaitForCompletion(BUSY_WAIT_TIME_OUT);
    return_status = optiga_lib_status;

    if (return_status != OPTIGA_LIB_SUCCESS)
    {
        TRUSTM_PROVIDER_ERRFN("Error signing in trustm_rsa_signature_digest_sign_final\n");
        goto error;
    }
    
    // copy signed buffer
    *siglen = temp_siglen;
    if (*siglen > sigsize)
    {
        TRUSTM_PROVIDER_ERRFN("Error output siglen : %d larger than sigsize : %d\n", *siglen, sigsize);
        goto error;
    }
    memcpy(sig, temp_sig, *siglen);
    
	TRUSTM_PROVIDER_SSL_MUTEX_RELEASE
    TRUSTM_PROVIDER_DBGFN("<");
    return 1;
error:
    TRUSTM_PROVIDER_SSL_MUTEX_RELEASE
    return 0;
}

static int trustm_ecdsa_signature_digest_sign_final(void *ctx, unsigned char *sig, size_t *siglen, size_t sigsize)
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    optiga_lib_status_t return_status;
    uint8_t digest_size;

    uint8_t temp_sig[500];
    uint16_t temp_siglen = sizeof(temp_sig);
    TRUSTM_PROVIDER_DBGFN(">");
    if (sig == NULL)
    {
        // size query only, the hash context must not be finalized here
        *siglen = temp_siglen;
        return *siglen > 0;
    }

    if (!trustm_signature_digest_finalize(trustm_signature_ctx))
        return 0;

    TRUSTM_PROVIDER_SSL_MUTEX_ACQUIRE
    trustm_signature_ctx->me_crypt = me_crypt;

    digest_size = trustm_ecdsa_digest_length(trustm_signature_ctx);
    if (digest_size == 0)
        goto error;
    int byte_string_offset = (trustm_signature_ctx->trustm_ec_key->key_curve == OPTIGA_ECC_CURVE_BRAIN_POOL_P_512R1
                            || trustm_signature_ctx->trustm_ec_key->key_curve == OPTIGA_ECC_CURVE_NIST_P_521)
                            ? 3 : 2;

    trustm_crypt_ShieldedConnection();
    optiga_lib_status = OPTIGA_LIB_BUSY;
    return_status = optiga_crypt_ecdsa_sign(trustm_signature_ctx->me_crypt,
                                        trustm_signature_ctx->digest,
                                        digest_size,
                                        trustm_signature_ctx->trustm_ec_key->private_key_id,
                                        temp_sig+byte_string_offset,
                                        &temp_siglen);
    if (OPTIGA_LIB_SUCCESS != return_status)
    {
        TRUSTM_PROVIDER_ERRFN("Error in optiga_crypt_ecdsa_sign\nError code : 0x%.4X\n", return_status);
        goto error;
    }
    // Wait until the optiga_crypt_ecdsa_sign operation is completed
    trustmProvider_WaitForCompletion(BUSY_WAIT_TIME_OUT);
    return_status = optiga_lib_status;

    if (return_status != OPTIGA_LIB_SUCCESS)
    {
        TRUSTM_PROVIDER_ERRFN("Error signing in trustm_ecdsa_signature_digest_sign_final\n");
        goto error;
    }
    
    // formatting signature to byte string
    if (byte_string_offset == 2)
    {
        temp_sig[0] = 0x30; // byte string
        temp_sig[1] = temp_siglen;
    }

    else 
    {   trustm_ecc_r_s_padding_check(temp_sig+byte_string_offset,&temp_siglen);
        temp_sig[0] = 0x30;
        temp_sig[1] = 0x81;
        temp_sig[2] = temp_siglen;
    }

    // copy signed buffer
    *siglen = temp_siglen + byte_string_offset;
    if (*siglen > sigsize)
    {
        TRUSTM_PROVIDER_ERRFN("Error output siglen : %d larger than sigsize : %d\n", *siglen, sigsize);
        goto error;
    }
    memcpy(sig, temp_sig, *siglen);
    
	TRUSTM_PROVIDER_SSL_MUTEX_RELEASE
    TRUSTM_PROVIDER_DBGFN("<");
    return 1;
error:
    TRUSTM_PROVIDER_SSL_MUTEX_RELEASE
    return 0;
}



static int trustm_rsa_signature_digest_sign(void *ctx, unsigned char *sig, size_t *siglen, size_t sigsize, const unsigned char *data, size_t datalen)
{
    TRUSTM_PROVIDER_DBGFN(">");
    // size query only, data must not be hashed twice
    if (sig == NULL)
        return trustm_rsa_signature_digest_sign_final(ctx, NULL, siglen, 0);

    if (!trustm_signature_digest_update(ctx, data, datalen))
        return 0;

    TRUSTM_PROVIDER_DBGFN("<");
    return trustm_rsa_signature_digest_sign_final(ctx, sig, siglen, sigsize);
}


static int trustm_ecdsa_signature_digest_sign(void *ctx, unsigned char *sig, size_t *siglen, size_t sigsize, const unsigned char *data, size_t datalen)
{
    TRUSTM_PROVIDER_DBGFN(">");
    // size query only, data must not be hashed twice
    if (sig == NULL)
        return trustm_ecdsa_signature_digest_sign_final(ctx, NULL, siglen, 0);

    if (!trustm_signature_digest_update(ctx, data, datalen))
        return 0;

    TRUSTM_PROVIDER_DBGFN("<");
    return trustm_ecdsa_signature_digest_sign_final(ctx, sig, siglen, sigsize);
}

static int trustm_rsa_signature_digest_verify_final(void *ctx, const unsigned char *sig, size_t siglen)
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    optiga_lib_status_t return_status;
    uint8_t digest_size;
    public_key_from_host_t public_key_details;
    
    uint8_t public_key_buffer[500];
    uint16_t public_key_buffer_length = sizeof(public_key_buffer);
    TRUSTM_PROVIDER_DBGFN(">");    
    if (!trustm_signature_digest_finalize(trustm_signature_ctx))
        return 0;

    TRUSTM_PROVIDER_SSL_MUTEX_ACQUIRE
    trustm_signature_ctx->me_crypt = me_crypt;
    printf("siglen : %d\n", siglen);
    if (sig == NULL)
        printf("sig is NULL");
    // convert public key to trustm's public key format
    public_key_buffer[0] = 0x03;
    if (trustm_signature_ctx->trustm_rsa_key->key_size == OPTIGA_RSA_KEY_2048_BIT_EXPONENTIAL)
    {
        public_key_buffer[1] = 0x82;
        public_key_buffer[2] = 0x01;

        if (trustm_signature_ctx->trustm_rsa_key->modulus[0] > 0x7F)
            public_key_buffer[3] = 0x0f;
        
        else
            public_key_buffer[3] = 0x0e;
        
        public_key_buffer[4] = 0x00;
        public_key_buffer[5] = 0x30;
        public_key_buffer[6] = 0x82;
        public_key_buffer[7] = 0x01;

        if (trustm_signature_ctx->trustm_rsa_key->modulus[0] > 0x7F)
            public_key_buffer[8] = 0x0a;
        
        else
            public_key_buffer[8] = 0x09;
        
        public_key_buffer[9] = 0x02;
        public_key_buffer[10] = 0x82;
        public_key_buffer[11] =  0x01;

        if (trustm_signature_ctx->trustm_rsa_key->modulus[0] > 0x7F)
            public_key_buffer[12] = 0x01;

        else
            public_key_buffer[12] = 0x00;
        
        public_key_buffer_length = 13;
        
        if (trustm_signature_ctx->trustm_rsa_key->modulus[0] > 0x7F)
        {
            public_key_buffer[13] = 0x00;
            memcpy(public_key_buffer+14, trustm_signature_ctx->trustm_rsa_key->modulus, trustm_signature_ctx->trustm_rsa_key->modulus_length);
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 14] = 0x02;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 15] = 0x03;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 16] = 0x01;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 17] = 0x00;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 18] = 0x01;
            public_key_buffer_length += 1 + trustm_signature_ctx->trustm_rsa_key->modulus_length + 5;
        }    

        else 
        {
            memcpy(public_key_buffer+13, trustm_signature_ctx->trustm_rsa_key->modulus, trustm_signature_ctx->trustm_rsa_key->modulus_length);
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 13] = 0x02;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 14] = 0x03;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 15] = 0x01;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 16] = 0x00;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 17] = 0x01;
            public_key_buffer_length += trustm_signature_ctx->trustm_rsa_key->modulus_length + 5; 
        }
    }

    else 
    {
        public_key_buffer[1] = 0x81;
        
        if (trustm_signature_ctx->trustm_rsa_key->modulus[0] > 0x7F)
            public_key_buffer[2] = 0x8e;
        
        else 
            public_key_buffer[2] = 0x8d;

        public_key_buffer[3] = 0x00;
        public_key_buffer[4] = 0x30;
        public_key_buffer[5] = 0x81;

        if (trustm_signature_ctx->trustm_rsa_key->modulus[0] > 0x7F)
            public_key_buffer[6] = 0x8a;
        
        else 
            public_key_buffer[6] = 0x89;

        public_key_buffer[7] = 0x02;
        public_key_buffer[8] = 0x81;

        if (trustm_signature_ctx->trustm_rsa_key->modulus[0] > 0x7F)
            public_key_buffer[9] = 0x81;
        
        else 
            public_key_buffer[9] = 0x80;

        public_key_buffer_length = 10;

        if (trustm_signature_ctx->trustm_rsa_key->modulus[0] > 0x7F)
        {
            public_key_buffer[10] = 0x00;
            memcpy(public_key_buffer+11, trustm_signature_ctx->trustm_rsa_key->modulus, trustm_signature_ctx->trustm_rsa_key->modulus_length);
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 11] = 0x02;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 12] = 0x03;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 13] = 0x01;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 14] = 0x00;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 15] = 0x01;
            public_key_buffer_length += 1 + trustm_signature_ctx->trustm_rsa_key->modulus_length + 5;
        }

        else 
        {
            memcpy(public_key_buffer+10, trustm_signature_ctx->trustm_rsa_key->modulus, trustm_signature_ctx->trustm_rsa_key->modulus_length);
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 10] = 0x02;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 11] = 0x03;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 12] = 0x01;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 13] = 0x00;
            public_key_buffer[trustm_signature_ctx->trustm_rsa_key->modulus_length + 14] = 0x01;
            public_key_buffer_length += trustm_signature_ctx->trustm_rsa_key->modulus_length + 5;
        }     
    }

    digest_size = (uint8_t)trustm_signature_ctx->md_size;
    public_key_details.public_key = public_key_buffer;
    public_key_details.length = public_key_buffer_length;
    public_key_details.key_type = (uint8_t)trustm_signature_ctx->trustm_rsa_key->key_size;

    trustm_crypt_ShieldedConnection();
    optiga_lib_status = OPTIGA_LIB_BUSY;
    return_status = optiga_crypt_rsa_verify(trustm_signature_ctx->me_crypt,
                                            trustm_signature_ctx->rsa_sign_scheme,
                                            trustm_signature_ctx->digest,
                                            digest_size,
                                            (uint8_t *)sig,
                                            (uint16_t)siglen,
                                            OPTIGA_CRYPT_HOST_DATA,
                                            &public_key_details,
                                            0x0000);
    if (OPTIGA_LIB_SUCCESS != return_status)
    {
        TRUSTM_PROVIDER_ERRFN("Error verifying in optiga_crypt_rsa_verify\n Error code: 0x%.4x\n", return_status);
        goto error;
    }
    // Wait until the optiga_crypt_rsa_verify operation is completed
    trustmProvider_WaitForCompletion(BUSY_WAIT_TIME_OUT);
    return_status = optiga_lib_status;

    if (return_status != OPTIGA_LIB_SUCCESS)
    {
        TRUSTM_PROVIDER_ERRFN("Error verifying in trustm_rsa_signature_digest_verify_final\nError code: 0x%.4x\n", return_status);
        goto error;
    }
	TRUSTM_PROVIDER_SSL_MUTEX_RELEASE
    TRUSTM_PROVIDER_DBGFN("<");
    return 1;
error:
    TRUSTM_PROVIDER_SSL_MUTEX_RELEASE
    return 0;
}

static int trustm_ecdsa_signature_digest_verify_final(void *ctx, const unsigned char *sig, size_t siglen)
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    optiga_lib_status_t return_status;
    uint8_t digest_size;
    public_key_from_host_t public_key_details;

    void *uncompressed_pubkey_buffer = NULL;
    uint16_t uncompressed_pubkey_buffer_length;
    uint8_t pubkey_buffer[300];
    uint16_t pubkey_buffer_length;

    uint8_t input_sig[300];
    uint16_t input_sig_len = sizeof(input_sig);
    size_t sig_header_len;
    size_t sig_body_len;
    TRUSTM_PROVIDER_DBGFN(">");

    // expects a DER SEQUENCE with a short or one-byte (0x81) length
    if (sig == NULL || siglen < 2 || sig[0] != 0x30)
    {
        TRUSTM_PROVIDER_ERRFN("Invalid ECDSA signature encoding\n");
        return 0;
    }
    if (sig[1] < 0x80)
    {
        sig_header_len = 2;
        sig_body_len = sig[1];
    }
    else if (sig[1] == 0x81 && siglen >= 3)
    {
        sig_header_len = 3;
        sig_body_len = sig[2];
    }
    else
    {
        TRUSTM_PROVIDER_ERRFN("Invalid ECDSA signature encoding\n");
        return 0;
    }
    if (sig_header_len + sig_body_len != siglen || sig_body_len > sizeof(input_sig))
    {
        TRUSTM_PROVIDER_ERRFN("Invalid ECDSA signature length\n");
        return 0;
    }

    if (!trustm_signature_digest_finalize(trustm_signature_ctx))
        return 0;

    TRUSTM_PROVIDER_SSL_MUTEX_ACQUIRE
    trustm_signature_ctx->me_crypt = me_crypt;

    // getting public key from import 
    uncompressed_pubkey_buffer_length = trustm_ec_point_to_uncompressed_buffer(trustm_signature_ctx->trustm_ec_key, &uncompressed_pubkey_buffer);
    if (uncompressed_pubkey_buffer_length == 0
        || uncompressed_pubkey_buffer_length > sizeof(pubkey_buffer) - 4)
    {
        TRUSTM_PROVIDER_ERRFN("Missing or invalid EC public key\n");
        OPENSSL_free(uncompressed_pubkey_buffer);
        goto error;
    }

    pubkey_buffer[0] = 0x03;

    if (trustm_signature_ctx->trustm_ec_key->key_curve == OPTIGA_ECC_CURVE_NIST_P_521
        || trustm_signature_ctx->trustm_ec_key->key_curve == OPTIGA_ECC_CURVE_BRAIN_POOL_P_512R1)
    {
        pubkey_buffer[1] = 0x81;
        pubkey_buffer[2] = uncompressed_pubkey_buffer_length + 1;
        pubkey_buffer[3] = 0x00;

        // copy uncompressed form to buffer 
        memcpy(pubkey_buffer+4, uncompressed_pubkey_buffer, uncompressed_pubkey_buffer_length);

        pubkey_buffer_length = uncompressed_pubkey_buffer_length + 4;
    }

    else 
    {
        pubkey_buffer[1] = uncompressed_pubkey_buffer_length + 1;
        pubkey_buffer[2] = 0x00;

        // copy uncompressed form to buffer
        memcpy(pubkey_buffer+3, uncompressed_pubkey_buffer, uncompressed_pubkey_buffer_length);   
    
        pubkey_buffer_length = uncompressed_pubkey_buffer_length + 3;
    }

    // free temp buffer
    OPENSSL_free(uncompressed_pubkey_buffer);

    // Trust M takes the SEQUENCE contents (R and S) without the outer header
    memcpy(input_sig, sig + sig_header_len, sig_body_len);
    input_sig_len = (uint16_t)sig_body_len;

    digest_size = trustm_ecdsa_digest_length(trustm_signature_ctx);
    if (digest_size == 0)
        goto error;
    public_key_details.public_key = pubkey_buffer;
    public_key_details.length = pubkey_buffer_length;
    public_key_details.key_type = (uint8_t)trustm_signature_ctx->trustm_ec_key->key_curve;
    trustm_crypt_ShieldedConnection();
    optiga_lib_status = OPTIGA_LIB_BUSY;
    return_status = optiga_crypt_ecdsa_verify(trustm_signature_ctx->me_crypt,
                                            trustm_signature_ctx->digest,
                                            digest_size,
                                            (uint8_t *)input_sig,
                                            (uint16_t)input_sig_len,
                                            OPTIGA_CRYPT_HOST_DATA,
                                            &public_key_details);
    if (OPTIGA_LIB_SUCCESS != return_status)
    {
        TRUSTM_PROVIDER_ERRFN("Error verifying in optiga_crypt_ecdsa_verify\n Error code: 0x%.4x\n", return_status);
        goto error;
    }
    // Wait until the optiga_crypt_ecdsa_verify operation is completed
    trustmProvider_WaitForCompletion(BUSY_WAIT_TIME_OUT);
    return_status = optiga_lib_status;

    if (return_status != OPTIGA_LIB_SUCCESS)
    {
        TRUSTM_PROVIDER_ERRFN("Error verifying in trustm_ecdsa_signature_digest_verify_final\nError code: 0x%.4x\n", return_status);
        goto error;
    }
    
    TRUSTM_PROVIDER_SSL_MUTEX_RELEASE
    TRUSTM_PROVIDER_DBGFN("<");
    return 1;
error:
    TRUSTM_PROVIDER_SSL_MUTEX_RELEASE
    return 0;
}

static int trustm_rsa_signature_set_ctx_params(void *ctx, const OSSL_PARAM params[])
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    const OSSL_PARAM *p;
    const char *mdname;

    TRUSTM_PROVIDER_DBGFN(">");
    if (params == NULL)
        return 1;
    
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST);
    if (p != NULL)
    {
        if (p->data_type != OSSL_PARAM_UTF8_STRING)
            return 0;

        mdname = p->data;
        if (strcasecmp("RSA+SHA256", mdname) == 0)
            mdname = "SHA256";

        if (!rsa_signature_scheme_init(trustm_signature_ctx, mdname))
            return 0;
    }

    TRUSTM_PROVIDER_DBGFN("<");
    return 1;
}

static int trustm_ecdsa_signature_set_ctx_params(void *ctx, const OSSL_PARAM params[])
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    const OSSL_PARAM *p;
    TRUSTM_PROVIDER_DBGFN(">");
    if (params == NULL)
        return 1;
    
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST);
    if (p != NULL)
    {
        if (p->data_type != OSSL_PARAM_UTF8_STRING)
        {            
            TRUSTM_PROVIDER_ERRFN("Invalid data type for digest parameter\n");
            return 0;
        }

        if (!ecdsa_signature_scheme_init(trustm_signature_ctx, p->data))
            return 0;
    }
    TRUSTM_PROVIDER_DBGFN("<");
    return 1;
}


static const OSSL_PARAM * trustm_rsa_signature_settable_ctx_params(void *ctx, void *provctx)
{
    static OSSL_PARAM settable[] = {
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, NULL, 0),
        OSSL_PARAM_END
    };

    return settable;
}


static const OSSL_PARAM * trustm_ecdsa_signature_settable_ctx_params(void *ctx, void *provctx)
{
    static OSSL_PARAM settable[] = {
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_END
    };

    return settable;
}
static int trustm_signature_get_ctx_params(void *ctx, OSSL_PARAM params[])
{
    trustm_signature_ctx_t *trustm_signature_ctx = ctx;
    X509_ALGOR* x509_algor = NULL;
    ASN1_OBJECT *oid = NULL;
    OSSL_PARAM *p;
    unsigned char *aid = NULL;
    int aid_len = 0;
    int res = 0;
    TRUSTM_PROVIDER_DBGFN(">");

    x509_algor = X509_ALGOR_new();
    if (x509_algor == NULL)
        goto error;

    // if the signature algorithm is RSA
    if (trustm_signature_ctx->trustm_rsa_key != NULL)
    {
        switch (trustm_signature_ctx->rsa_sign_scheme) {
        case OPTIGA_RSASSA_PKCS1_V15_SHA256:
            oid = OBJ_nid2obj(NID_sha256WithRSAEncryption);
            break;

        case OPTIGA_RSASSA_PKCS1_V15_SHA384:
            oid = OBJ_nid2obj(NID_sha384WithRSAEncryption);
            break;

        case OPTIGA_RSASSA_PKCS1_V15_SHA512:
            oid = OBJ_nid2obj(NID_sha512WithRSAEncryption);
            break;

        default:
            goto error; 
        }

        X509_ALGOR_set0(x509_algor, oid, V_ASN1_NULL, NULL);
    }

    // if the signature algorithm is ecdsa
    if (trustm_signature_ctx->trustm_ec_key != NULL)
    {
        if (trustm_signature_ctx->md != NULL && EVP_MD_is_a(trustm_signature_ctx->md, "SHA2-384"))
            oid = OBJ_nid2obj(NID_ecdsa_with_SHA384);

        else if (trustm_signature_ctx->md != NULL && EVP_MD_is_a(trustm_signature_ctx->md, "SHA2-512"))
            oid = OBJ_nid2obj(NID_ecdsa_with_SHA512);

        else
            oid = OBJ_nid2obj(NID_ecdsa_with_SHA256);

        // RFC 5758: ecdsa-with-SHA* parameters must be absent
        X509_ALGOR_set0(x509_algor, oid, V_ASN1_UNDEF, NULL);
    }

    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);
    if (p != NULL)
    {
        aid_len = i2d_X509_ALGOR(x509_algor, &aid);
        if (aid_len <= 0)
            goto error;

        if (!OSSL_PARAM_set_octet_string(p, aid, aid_len))
            goto error;
    }

    TRUSTM_PROVIDER_DBGFN("<");
    res = 1;
error:
    if (aid) OPENSSL_free(aid);
    if (x509_algor) X509_ALGOR_free(x509_algor);
    return res;
}

static const OSSL_PARAM *trustm_signature_gettable_ctx_params(void *ctx, void *provctx)
{
    static OSSL_PARAM gettable[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_END
    };

    return gettable;
}

const OSSL_DISPATCH trustm_rsa_signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void(*)(void))trustm_signature_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void(*)(void))trustm_signature_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX, (void(*)(void))trustm_signature_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void(*)(void))trustm_rsa_signature_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN, (void(*)(void))trustm_rsa_signature_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void(*)(void))trustm_rsa_signature_digest_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (void(*)(void))trustm_rsa_signature_digest_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (void(*)(void))trustm_rsa_signature_digest_sign_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void(*)(void))trustm_rsa_signature_digest_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, (void(*)(void))trustm_rsa_signature_digest_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, (void(*)(void))trustm_rsa_signature_digest_verify_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void(*)(void))trustm_rsa_signature_digest_sign },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void(*)(void))trustm_signature_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void(*)(void))trustm_signature_gettable_ctx_params },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void(*)(void))trustm_rsa_signature_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void(*)(void))trustm_rsa_signature_settable_ctx_params },
    { 0, NULL }
};


const OSSL_DISPATCH trustm_ecdsa_signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void(*)(void))trustm_signature_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void(*)(void))trustm_signature_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX, (void(*)(void))trustm_signature_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void(*)(void))trustm_ecdsa_signature_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN, (void(*)(void))trustm_ecdsa_signature_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void(*)(void))trustm_ecdsa_signature_digest_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (void(*)(void))trustm_ecdsa_signature_digest_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (void(*)(void))trustm_ecdsa_signature_digest_sign_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void(*)(void))trustm_ecdsa_signature_digest_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, (void(*)(void))trustm_ecdsa_signature_digest_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, (void(*)(void))trustm_ecdsa_signature_digest_verify_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void(*)(void))trustm_ecdsa_signature_digest_sign },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void(*)(void))trustm_signature_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void(*)(void))trustm_signature_gettable_ctx_params },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void(*)(void))trustm_ecdsa_signature_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void(*)(void))trustm_ecdsa_signature_settable_ctx_params },
    { 0, NULL }
};
