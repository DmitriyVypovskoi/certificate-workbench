/* Experimental protocol v1. No sockets, file paths, private keys or arbitrary
 * OpenSSL options are accepted. The parent owns transport and deadlines. */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/ocsp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "verify.h"
#include "container.h"
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#define MAX_FRAME (1024u * 1024u)
#define MAX_TRAFFIC (16u * 1024u * 1024u)

int send_frame(unsigned char type, const void *data, uint32_t size) {
    unsigned char h[5] = {type, size >> 24, size >> 16, size >> 8, size};
    if (size > MAX_FRAME || fwrite(h, 1, 5, stdout) != 5) return 0;
    if (size && fwrite(data, 1, size, stdout) != size) return 0;
    return fflush(stdout) == 0;
}

static int read_frame(unsigned char *type, unsigned char **data, uint32_t *size) {
    unsigned char h[5];
    if (fread(h, 1, 5, stdin) != 5) return 0;
    *type = h[0];
    *size = ((uint32_t)h[1]<<24) | ((uint32_t)h[2]<<16) | ((uint32_t)h[3]<<8) | h[4];
    if (*size > MAX_FRAME) return 0;
    *data = malloc((size_t)*size + 1);
    if (!*data) return 0;
    if (*size && fread(*data, 1, *size, stdin) != *size) { free(*data); *data = NULL; return 0; }
    (*data)[*size] = 0;
    return 1;
}

int message(unsigned char type, const char *s) { return send_frame(type, s, (uint32_t)strlen(s)); }
static unsigned int u16(const unsigned char *p) { return ((unsigned int)p[0]<<8) | p[1]; }

static int certificates(SSL *ssl, int *sent) {
    if (*sent) return 1;
    STACK_OF(X509) *chain = SSL_get_peer_cert_chain(ssl);
    int count = chain ? sk_X509_num(chain) : 0;
    if (count > 32) return 0;
    for (int i = 0; i < count; i++) {
        X509 *cert = sk_X509_value(chain, i);
        int n = i2d_X509(cert, NULL);
        if (n <= 0 || (unsigned)n > MAX_FRAME) return 0;
        unsigned char *der = malloc((size_t)n);
        if (!der) return 0;
        unsigned char *cursor = der;
        int ok = i2d_X509(cert, &cursor) == n && send_frame('C', der, (uint32_t)n);
        free(der);
        if (!ok) return 0;
    }
    if (count) *sent = 1;
    return 1;
}

int main(void) {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    unsigned char type, *input = NULL;
    uint32_t size;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int exit_code = 1, certs_sent = 0;
    const char *failure = "helper initialization failed";
    if (!OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) goto done;
    if (!read_frame(&type, &input, &size)) goto done;
    if (type == 'Q') { int result = verify_selected(input, size); free(input); return result; }
    if (type == 'B') { int result = container_operation(input, size); OPENSSL_cleanse(input, size); free(input); return result; }
    if (type != 'I' || size < 10 || input[0] != 1) goto done;
    unsigned int min = u16(input + 1), max = u16(input + 3), flags = input[5];
    unsigned int sni_len = u16(input + 6);
    if (sni_len > 253 || size < 10u + sni_len || flags > 1) goto done;
    unsigned int alpn_len = u16(input + 8 + sni_len);
    if (size != 10u + sni_len + alpn_len || alpn_len > 4096) goto done;
    if ((min != TLS1_2_VERSION && min != TLS1_3_VERSION) || (max != TLS1_2_VERSION && max != TLS1_3_VERSION) || min > max) goto done;
    char sni[254];
    memcpy(sni, input + 8, sni_len); sni[sni_len] = 0;
    if (strlen(sni) != sni_len) goto done;
    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, (int)min) || !SSL_CTX_set_max_proto_version(ctx, (int)max)) goto done;
    /* Capture only. This dedicated operation does not make a trust decision. */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_max_cert_list(ctx, MAX_FRAME);
    ssl = SSL_new(ctx);
    if (!ssl) goto done;
    BIO *rbio = BIO_new(BIO_s_mem()), *wbio = BIO_new(BIO_s_mem());
    if (!rbio || !wbio) { BIO_free(rbio); BIO_free(wbio); goto done; }
    SSL_set_bio(ssl, rbio, wbio); /* SSL owns both BIOs from here. */
    SSL_set_connect_state(ssl);
    if (sni_len && !SSL_set_tlsext_host_name(ssl, sni)) goto done;
    if (flags && !SSL_set_tlsext_status_type(ssl, TLSEXT_STATUSTYPE_ocsp)) goto done;
    if (alpn_len && SSL_set_alpn_protos(ssl, input + 10 + sni_len, alpn_len) != 0) goto done;
    free(input); input = NULL;
    if (!message('V', OpenSSL_version(OPENSSL_VERSION))) goto done;
    unsigned int traffic = 0;
    for (unsigned int step = 0; step < 8192; step++) {
        ERR_clear_error();
        int rc = SSL_do_handshake(ssl);
        int ssl_error = rc == 1 ? SSL_ERROR_NONE : SSL_get_error(ssl, rc);
        if (!certificates(ssl, &certs_sent)) { failure = "certificate output limit or encoding error"; goto done; }
        while (BIO_ctrl_pending(wbio)) {
            unsigned char output[16384];
            int n = BIO_read(wbio, output, sizeof(output));
            if (n <= 0 || (traffic += (unsigned)n) > MAX_TRAFFIC || !send_frame('O', output, (uint32_t)n)) goto done;
        }
        if (rc == 1) {
            const unsigned char *alpn = NULL;
            unsigned int len = 0;
            SSL_get0_alpn_selected(ssl, &alpn, &len);
            const unsigned char *ocsp = NULL;
            long ocsp_len = SSL_get_tlsext_status_ocsp_resp(ssl, &ocsp);
            // OpenSSL versions differ on whether a malformed staple aborts
            // the handshake. Validate its encoding before reporting completion.
            // Authentication still requires a separately selected issuer.
            if (ocsp_len > 0) {
                if (!ocsp || (unsigned long)ocsp_len > MAX_FRAME) {
                    failure = "OCSP staple exceeds the capture limit";
                    goto done;
                }
                const unsigned char *cursor = ocsp;
                OCSP_RESPONSE *response = d2i_OCSP_RESPONSE(NULL, &cursor, ocsp_len);
                int valid = response && cursor == ocsp + ocsp_len;
                OCSP_RESPONSE_free(response);
                if (!valid) { failure = "malformed OCSP staple"; goto done; }
            }
            if (!message('T', SSL_get_version(ssl)) || !message('Y', SSL_get_cipher_name(ssl)) || !send_frame('P', alpn, len)) goto done;
            if (ocsp_len > 0 && !send_frame('S', ocsp, (uint32_t)ocsp_len)) goto done;
            if (!send_frame('Z', NULL, 0)) goto done;
            exit_code = 0;
            goto done;
        }
        if (ssl_error != SSL_ERROR_WANT_READ) {
            unsigned long code = ERR_peek_last_error();
            const char *reason = ERR_reason_error_string(code);
            failure = reason ? reason : "TLS handshake failed";
            goto done;
        }
        if (!send_frame('R', NULL, 0) || !read_frame(&type, &input, &size)) { failure = "TLS input ended"; goto done; }
        if (type == 'E' && size == 0) { failure = "peer closed during handshake"; goto done; }
        if (type != 'D' || size == 0 || (traffic += size) > MAX_TRAFFIC) { failure = "TLS input limit or protocol error"; goto done; }
        if (BIO_write(rbio, input, (int)size) != (int)size) goto done;
        free(input); input = NULL;
    }
    failure = "TLS step limit exceeded";
done:
    if (exit_code) message('F', failure);
    free(input);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return exit_code;
}
