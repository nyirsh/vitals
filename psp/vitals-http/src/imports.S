# libssl's functions vitals-http calls (tls.c): from sceSsl_lib, OpenSSL's under Sony's NIDs, as
# Sony's libhttp imports them, and from VitalsSsl, vitals' additions, which only vitals-ssl exports
# (the NIDs the Vita's vitals-ssl gives them: the first 4 bytes of SHA-1 of each name)
	.set noreorder

#include "pspimport.s"

	IMPORT_START "sceSsl_lib",0x00090011
	IMPORT_FUNC "sceSsl_lib",0x42FFA860,TLSv1_client_method
	IMPORT_FUNC "sceSsl_lib",0xFB8273FE,SSL_CTX_new
	IMPORT_FUNC "sceSsl_lib",0x588F2FE8,SSL_CTX_free
	IMPORT_FUNC "sceSsl_lib",0xAEBF278B,SSL_CTX_set_verify
	IMPORT_FUNC "sceSsl_lib",0xEBFB0E3C,SSL_new
	IMPORT_FUNC "sceSsl_lib",0x84833472,SSL_free
	IMPORT_FUNC "sceSsl_lib",0xB9C8CCE6,SSL_set_bio
	IMPORT_FUNC "sceSsl_lib",0x80608663,SSL_set_connect_state
	IMPORT_FUNC "sceSsl_lib",0xD53ACF30,SSL_do_handshake
	IMPORT_FUNC "sceSsl_lib",0xE7C29542,SSL_read
	IMPORT_FUNC "sceSsl_lib",0xB7CA8717,SSL_write
	IMPORT_FUNC "sceSsl_lib",0x9566709F,BIO_ctrl
# For Sony's libssl (tls_sony.c, the Options' TLS off): the rest of what Sony's libhttp uses
	IMPORT_FUNC "sceSsl_lib",0x529A9477,SSL_CTX_set_cert_verify_callback
	IMPORT_FUNC "sceSsl_lib",0xB3B04C58,SSL_get_error
	IMPORT_FUNC "sceSsl_lib",0x28B4DE33,BIO_new_socket
	IMPORT_FUNC "sceSsl_lib",0x5E5C873A,CRYPTO_free
	IMPORT_FUNC "sceSsl_lib",0x6038DEDE,d2i_X509
	IMPORT_FUNC "sceSsl_lib",0xC1A2E14B,X509_free
	IMPORT_FUNC "sceSsl_lib",0x0FF7BA68,X509_verify
	IMPORT_FUNC "sceSsl_lib",0xB87FFE37,X509_get_pubkey
	IMPORT_FUNC "sceSsl_lib",0x12C7718F,X509_get_subject_name
	IMPORT_FUNC "sceSsl_lib",0x4BE9030A,X509_get_issuer_name
	IMPORT_FUNC "sceSsl_lib",0x7D0E41F4,X509_NAME_cmp
	IMPORT_FUNC "sceSsl_lib",0x4C75B8E9,X509_NAME_entry_count
	IMPORT_FUNC "sceSsl_lib",0x5040E836,X509_NAME_get_entry
	IMPORT_FUNC "sceSsl_lib",0x8D484361,sony_name_entry_parts
	IMPORT_FUNC "sceSsl_lib",0x76A46EDA,sony_extension
	IMPORT_FUNC "sceSsl_lib",0xCFA2F8EB,sony_basic_constraints
	IMPORT_FUNC "sceSsl_lib",0x05E019A4,sony_not_after
	IMPORT_FUNC "sceSsl_lib",0x341843AB,sony_not_before

	IMPORT_START "VitalsSsl",0x00090011
	IMPORT_FUNC "VitalsSsl",0x258C6C64,vitalsSslBioNew
	IMPORT_FUNC "VitalsSsl",0x00FB3554,vitalsSslCtxSetDeferredVerify
	IMPORT_FUNC "VitalsSsl",0xD35E2515,vitalsSslGetVerifyResult
	IMPORT_FUNC "VitalsSsl",0x7B93015B,vitalsSslGetCertificateFlags
	IMPORT_FUNC "VitalsSsl",0xE6EB9C2D,vitalsSslGetTlsError
	IMPORT_FUNC "VitalsSsl",0xE0613333,vitalsSslTlsErrorIsMemory
	IMPORT_FUNC "VitalsSsl",0x184CAB4B,vitalsSslGetVersion
	IMPORT_FUNC "VitalsSsl",0x352F91AF,vitalsSslGetCiphersuite

# libssl's own library, to tell whether the app set it up (vh_tls_upgrade_ready)
	IMPORT_START "sceSsl",0x00090011
	IMPORT_FUNC "sceSsl",0x0EB43B06,sceSslGetUsedMemoryCurrent
