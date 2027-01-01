package chromesource

const (
	rootStore       = "net/data/ssl/chrome_root_store/"
	sslConfig       = "net/ssl/ssl_config_service.cc"
	sslConfigMgr    = "chrome/browser/ssl/ssl_config_service_manager.cc"
	sslConfigMojo   = "services/network/ssl_config_service_mojo.cc"
	preconnector    = "chrome/browser/navigation_predictor/search_engine_preconnector.cc"
	quicSession     = "net/quic/quic_chromium_client_session.cc"
	webTransport    = "net/quic/dedicated_web_transport_http3_client.cc"
	sslClientSocket = "net/socket/ssl_client_socket_impl.cc"
	clientContext   = "net/socket/ssl_client_socket.cc"
	userAgentUtils  = "components/embedder_support/user_agent_utils.cc"
	acceptConstants = "content/common/content_constants_internal.h"
	boringExtension = "ssl/extensions.cc"
	sslConnectJob   = "net/socket/ssl_connect_job.cc"
	localesGNI      = "build/config/locales.gni"
	languagePrefs   = "components/language/core/browser/language_prefs.cc"
	profileNetwork  = "chrome/browser/net/profile_network_context_service.cc"
	httpUtil        = "net/http/http_util.cc"
	httpUtilTest    = "net/http/http_util_unittest.cc"

	quicheTLSConnection    = "quiche/quic/core/crypto/tls_connection.cc"
	quicheClientHandshaker = "quiche/quic/core/tls_client_handshaker.cc"
)

var Manifest = []Anchor{
	{Name: "chrome.version", Repo: Chromium, Path: "chrome/VERSION", Kind: KindVersion},

	{Name: "boringssl.defines.sign", Repo: BoringSSL, Path: "include/openssl/ssl.h", Kind: KindDefines, Symbol: "SSL_SIGN_"},
	{Name: "boringssl.defines.group", Repo: BoringSSL, Path: "include/openssl/ssl.h", Kind: KindDefines, Symbol: "SSL_GROUP_"},
	{Name: "boringssl.defines.extension", Repo: BoringSSL, Path: "include/openssl/tls1.h", Kind: KindDefines, Symbol: "TLSEXT_TYPE_"},

	{Name: "tls.verify_prefs", Repo: Chromium, Path: sslClientSocket, Kind: KindIdentList, Symbol: "kVerifyPrefs", Tokens: `SSL_SIGN_\w+`},
	{Name: "tls.verify_prefs_mldsa", Repo: Chromium, Path: sslClientSocket, Kind: KindIdentList, Symbol: "kVerifyPrefsWithMlDsa", Tokens: `SSL_SIGN_\w+`},
	{Name: "tls.cipher_command", Repo: Chromium, Path: sslClientSocket, Kind: KindCapture, Symbol: `std::string command\("([^"]*)"\)`},
	{Name: "tls.ssl_calls", Repo: Chromium, Path: sslClientSocket, Kind: KindCalls},
	{Name: "tls.client_init", Repo: Chromium, Path: sslClientSocket, Kind: KindRegion, Symbol: `int SSLClientSocketImpl::Init\(\)`},
	{Name: "tls.groups", Repo: Chromium, Path: sslConfig, Kind: KindStructList, Symbol: "kDefaultSSLSupportedGroups"},
	{Name: "tls.groups_prefer_p384", Repo: Chromium, Path: sslConfig, Kind: KindStructList, Symbol: "kECCPreferP384SSLSupportedGroups"},
	{Name: "tls.trust_anchor_ids", Repo: Chromium, Path: rootStore + "root_store.textproto", Kind: KindTrustAnchorIDs},
	{Name: "tls.trust_anchor_certs", Repo: Chromium, Path: rootStore + "root_store.textproto", Kind: KindTrustAnchorCerts},
	{Name: "tls.root_store_version", Repo: Chromium, Path: rootStore + "root_store.textproto", Kind: KindCapture, Symbol: `(?m)^version_major:\s*(\d+)`},
	{Name: "tls.root_store_certs", Repo: Chromium, Path: rootStore + "root_store.certs", Kind: KindFile},
	{Name: "tls.additional_certs", Repo: Chromium, Path: rootStore + "additional.certs", Kind: KindFile},
	{Name: "tls.trust_anchor_override", Repo: Chromium, Path: "chrome/browser/component_updater/pki_metadata_component_installer.cc", Kind: KindRegion, Symbol: `bool PKIMetadataComponentInstallerService::UpdateCRSTrustAnchorIDs\(`},
	{Name: "tls.trust_anchor_encoding", Repo: Chromium, Path: "net/cert/x509_util.cc", Kind: KindRegion, Symbol: `std::vector<uint8_t> EncodeTlsRequestedTrustAnchorIDList\(`},
	{Name: "tls.trust_anchor_selection", Repo: Chromium, Path: sslConfigMgr, Kind: KindLines, Symbol: `TrustAnchorIDs|kVerifyMTCs|kNonMtc`},
	{Name: "tls.ssl_prefs", Repo: Chromium, Path: sslConfigMgr, Kind: KindRegion, Symbol: `void SSLConfigServiceManager::RegisterPrefs\(`},
	{Name: "tls.ech_pref_default", Repo: Chromium, Path: sslConfigMgr, Kind: KindCapture, Symbol: `(?s)RegisterBooleanPref\(\s*prefs::kEncryptedClientHelloEnabled,\s*(.*?)\s*\);`},
	{Name: "tls.ssl_prefs_binding", Repo: Chromium, Path: sslConfigMgr, Kind: KindRegion, Symbol: `SSLConfigServiceManager::SSLConfigServiceManager\(`},
	{Name: "tls.new_ssl_config", Repo: Chromium, Path: sslConfigMgr, Kind: KindRegion, Symbol: `SSLConfigServiceManager::GetNewSSLConfig\(\)`},
	{Name: "tls.compliance", Repo: Chromium, Path: sslConfigMgr, Kind: KindRegion, Symbol: `void SSLConfigServiceManager::ConfigureSSLComplianceSettings\(`},
	{Name: "tls.connect_job", Repo: Chromium, Path: sslConnectJob, Kind: KindLines, Symbol: `trust_anchor|server_padding|ech_config|early_data`},
	{Name: "tls.ssl_connect", Repo: Chromium, Path: sslConnectJob, Kind: KindRegion, Symbol: `int SSLConnectJob::DoSSLConnect\(\)`},
	{Name: "tls.connect_job_ech", Repo: Chromium, Path: sslConnectJob, Kind: KindRegion, Symbol: `bool IsEchEnabled\(SSLClientContext\*`},
	{Name: "tls.configure_ech", Repo: Chromium, Path: sslClientSocket, Kind: KindRegion, Symbol: `int SSLClientSocketImpl::ConfigureEch\(\)`},
	{Name: "tls.force_http11", Repo: Chromium, Path: "net/http/http_server_properties.cc", Kind: KindRegion, Symbol: `void HttpServerProperties::MaybeForceHTTP11\(`},
	{Name: "tls.connect_job_params", Repo: Chromium, Path: "net/socket/connect_job_params_factory.cc", Kind: KindFile},
	{Name: "tls.session_params", Repo: Chromium, Path: "net/http/http_network_session.cc", Kind: KindFile},
	{Name: "tls.ssl_config_reads", Repo: Chromium, Path: sslClientSocket, Kind: KindCapture, Symbol: `ssl_config_\.(\w+)`},
	{Name: "tls.context_reads", Repo: Chromium, Path: sslClientSocket, Kind: KindCapture, Symbol: `context_->(\w+)\(`},
	{Name: "tls.context_config_reads", Repo: Chromium, Path: sslClientSocket, Kind: KindCapture, Symbol: `context_->config\(\)\.(\w+)`},
	{Name: "tls.context_config", Repo: Chromium, Path: "net/ssl/ssl_config_service.h", Kind: KindRegion, Symbol: `struct NET_EXPORT SSLContextConfig\s*\{`},
	{Name: "tls.context_groups", Repo: Chromium, Path: sslConfig, Kind: KindRegion, Symbol: `std::vector<uint16_t> SSLContextConfig::GetSupportedGroups\(`},
	{Name: "tls.server_padding", Repo: Chromium, Path: sslConfig, Kind: KindRegion, Symbol: `SSLContextConfig::RequestServerPadding\(\)`},
	{Name: "tls.trust_anchor_advertise", Repo: Chromium, Path: sslConfig, Kind: KindRegion, Symbol: `bool SSLContextConfig::ShouldAdvertiseTrustAnchorIDs\(\)`},
	{Name: "tls.trust_anchor_select", Repo: Chromium, Path: sslConfig, Kind: KindRegion, Symbol: `SSLContextConfig::SelectAllTrustAnchorIDs\(\)`},
	{Name: "tls.context_config_mojo", Repo: Chromium, Path: "services/network/ssl_config_type_converter.cc", Kind: KindRegion, Symbol: `net::SSLContextConfig MojoSSLConfigToSSLContextConfig\(`},
	{Name: "tls.context_config_mojom", Repo: Chromium, Path: "services/network/public/mojom/ssl_config.mojom", Kind: KindRegion, Symbol: `struct SSLConfig\s*\{`},
	{Name: "tls.client_context_ech_mode", Repo: Chromium, Path: clientContext, Kind: KindRegion, Symbol: `EchMode SSLClientContext::GetEchMode\(`},
	{Name: "tls.client_context_ech_enabled", Repo: Chromium, Path: clientContext, Kind: KindRegion, Symbol: `bool SSLClientContext::IsEchEnabled\(`},
	{Name: "tls.client_context_init", Repo: Chromium, Path: clientContext, Kind: KindRegion, Symbol: `SSLClientContext::SSLClientContext\(`},
	{Name: "tls.client_context_update", Repo: Chromium, Path: clientContext, Kind: KindRegion, Symbol: `void SSLClientContext::OnSSLContextConfigChanged\(`},
	{Name: "tls.ech_mode", Repo: Chromium, Path: sslConfigMojo, Kind: KindRegion, Symbol: `net::EchMode SSLConfigServiceMojo::GetEchMode\(`},
	{Name: "tls.ech_enabled_init", Repo: Chromium, Path: sslConfigMojo, Kind: KindRegion, Symbol: `SSLConfigServiceMojo::SSLConfigServiceMojo\(`},
	{Name: "tls.ech_enabled_update", Repo: Chromium, Path: sslConfigMojo, Kind: KindRegion, Symbol: `void SSLConfigServiceMojo::OnSSLConfigUpdated\(`},
	{Name: "tls.cert_compression", Repo: Chromium, Path: "net/ssl/cert_compression.cc", Kind: KindFile},
	{Name: "features.net", Repo: Chromium, Path: "net/base/features.cc", Kind: KindFeatures},
	{Name: "features.chrome", Repo: Chromium, Path: "chrome/common/chrome_features.cc", Kind: KindFeatures},
	{Name: "features.quic_session", Repo: Chromium, Path: quicSession, Kind: KindFeatures},
	{Name: "params.net", Repo: Chromium, Path: "net/base/features.cc", Kind: KindFeatureParams},
	{Name: "params.chrome", Repo: Chromium, Path: "chrome/common/chrome_features.cc", Kind: KindFeatureParams},
	{Name: "features.blink_runtime", Repo: Chromium, Path: "third_party/blink/renderer/platform/runtime_enabled_features.json5", Kind: KindBlinkRuntimeFeatures},
	{Name: "features.web_transport", Repo: Chromium, Path: webTransport, Kind: KindFeatures},
	{Name: "params.web_transport", Repo: Chromium, Path: webTransport, Kind: KindFeatureParams},

	{Name: "boringssl.verify_sigalgs", Repo: BoringSSL, Path: boringExtension, Kind: KindIdentList, Symbol: "kVerifySignatureAlgorithms", Tokens: `SSL_SIGN_\w+`},
	{Name: "boringssl.sigalgs_grease_flag", Repo: BoringSSL, Path: boringExtension, Kind: KindCapture, Symbol: `if \(hs->ssl->ctx->(\w+) &&\s*!CBB_add_u16\(&sigalgs_cbb`},
	{Name: "boringssl.extensions", Repo: BoringSSL, Path: boringExtension, Kind: KindIdentList, Symbol: "kExtensions", Tokens: `TLSEXT_TYPE_\w+`},
	{Name: "boringssl.sigalgs_clienthello", Repo: BoringSSL, Path: boringExtension, Kind: KindRegion, Symbol: `static bool ext_sigalgs_add_clienthello\(`},
	{Name: "boringssl.psk_clienthello", Repo: BoringSSL, Path: boringExtension, Kind: KindRegion, Symbol: `static bool ext_pre_shared_key_add_clienthello\(`},
	{Name: "boringssl.ticket_age", Repo: BoringSSL, Path: boringExtension, Kind: KindLines, Symbol: `\bticket_age = `},
	{Name: "boringssl.trust_anchors_clienthello", Repo: BoringSSL, Path: boringExtension, Kind: KindRegion, Symbol: `static bool ext_trust_anchors_add_clienthello\(`},
	{Name: "boringssl.default_groups", Repo: BoringSSL, Path: "ssl/ssl_key_share.cc", Kind: KindIdentList, Symbol: "kDefaultSupportedGroupIds", Tokens: `SSL_GROUP_\w+`},
	{Name: "boringssl.post_quantum_groups", Repo: BoringSSL, Path: boringExtension, Kind: KindRegionIdents, Symbol: `static bool is_post_quantum_group\(`, Tokens: `SSL_GROUP_\w+`},
	{Name: "boringssl.key_share_selection", Repo: BoringSSL, Path: boringExtension, Kind: KindRegion, Symbol: `bool ssl_setup_key_shares\(SSL_HANDSHAKE \*hs, uint16_t override_group_id\)`},
	{Name: "boringssl.grease_value", Repo: BoringSSL, Path: "ssl/handshake.cc", Kind: KindRegion, Symbol: `static uint16_t grease_index_to_value\(`},
	{Name: "boringssl.grease_indices", Repo: BoringSSL, Path: "ssl/internal.h", Kind: KindRegion, Symbol: `enum ssl_grease_index_t`},
	{Name: "boringssl.ech_grease_payload", Repo: BoringSSL, Path: "ssl/encrypted_client_hello.cc", Kind: KindLines, Symbol: `random_size\(\d`},
	{Name: "boringssl.cipher_table", Repo: BoringSSL, Path: "ssl/ssl_cipher.cc", Kind: KindRegion, Symbol: `\bkCiphers\[\]\s*=\s*\{`},
	{Name: "boringssl.cipher_order", Repo: BoringSSL, Path: "ssl/ssl_cipher.cc", Kind: KindRegion, Symbol: `bool ssl_create_cipher_list\(`},

	{Name: "accept.document", Repo: Chromium, Path: acceptConstants, Kind: KindCString, Symbol: "kFrameAcceptHeaderValue"},
	{Name: "accept.document_jxl", Repo: Chromium, Path: acceptConstants, Kind: KindCString, Symbol: "kFrameAcceptHeaderValueWithJxl"},
	{Name: "accept.document_branches", Repo: Chromium, Path: acceptConstants, Kind: KindLines, Symbol: `BUILDFLAG|kFrameAcceptHeader|^\s*"|#else|#endif`},
	{Name: "accept.sxg_suffix", Repo: Chromium, Path: "content/browser/web_package/signed_exchange_consts.h", Kind: KindCString, Symbol: "kAcceptHeaderSignedExchangeSuffix"},
	{Name: "accept.frame_value", Repo: Chromium, Path: "content/public/browser/frame_accept_header.cc", Kind: KindRegion, Symbol: `std::string FrameAcceptHeaderValue\(`},
	{Name: "accept.sxg_allowed", Repo: Chromium, Path: "chrome/browser/chrome_content_browser_client.cc", Kind: KindRegion, Symbol: `bool ChromeContentBrowserClient::AllowSignedExchange\(`},
	{Name: "language.locale_lists", Repo: Chromium, Path: "components/components_locale_settings.grd", Kind: KindGRDMessage, Symbol: "IDS_ACCEPT_LANGUAGES"},
	{Name: "language.all_locales", Repo: Chromium, Path: localesGNI, Kind: KindGNList, Symbol: "all_chrome_locales"},
	{Name: "language.extended_locales", Repo: Chromium, Path: localesGNI, Kind: KindGNList, Symbol: "extended_locales"},
	{Name: "language.pseudolocales", Repo: Chromium, Path: localesGNI, Kind: KindGNList, Symbol: "pseudolocales"},
	{Name: "language.platform_locales", Repo: Chromium, Path: localesGNI, Kind: KindLines, Symbol: `^[^#]*\b(platform_pak_locales|enable_pseudolocales)\b|^\s*\w+_locales [+-]=|^(if|} else)\b`},
	{Name: "language.selectable", Repo: Chromium, Path: "ui/base/l10n/chromium_language_matcher.cc", Kind: KindRegionStrings, Symbol: `kAcceptLanguageList\s*=`},
	{Name: "language.pref_default", Repo: Chromium, Path: languagePrefs, Kind: KindCapture, Symbol: `(?s)RegisterStringPref\(\s*language::prefs::kAcceptLanguages,\s*(.*?),\s*user_prefs::`},
	{Name: "language.pref_dedup", Repo: Chromium, Path: languagePrefs, Kind: KindRegion, Symbol: `LanguagePrefs::GetDeduplicatedUserLanguages\(`},
	{Name: "language.pref_update", Repo: Chromium, Path: languagePrefs, Kind: KindRegion, Symbol: `void LanguagePrefs::UpdateAcceptLanguagesPref\(`},
	{Name: "language.compute", Repo: Chromium, Path: profileNetwork, Kind: KindRegion, Symbol: `std::string ProfileNetworkContextService::ComputeAcceptLanguage\(\) const`},
	{Name: "language.compute_from_pref", Repo: Chromium, Path: profileNetwork, Kind: KindRegion, Symbol: `std::string ComputeAcceptLanguageFromPref\(`},
	{Name: "language.max_count", Repo: Chromium, Path: languagePrefs, Kind: KindRegion, Symbol: `std::string GetLanguagesWithMaxCount\(`},
	{Name: "language.request_header", Repo: Chromium, Path: "net/url_request/url_request_http_job.cc", Kind: KindRegion, Symbol: `void URLRequestHttpJob::AddExtraHeaders\(\)`},
	{Name: "language.expand", Repo: Chromium, Path: httpUtil, Kind: KindRegion, Symbol: `std::string HttpUtil::ExpandLanguageList\(`},
	{Name: "language.header", Repo: Chromium, Path: httpUtil, Kind: KindRegion, Symbol: `std::string HttpUtil::GenerateAcceptLanguageHeader\(`},
	{Name: "language.builder", Repo: Chromium, Path: httpUtil, Kind: KindRegion, Symbol: `class AcceptLanguageBuilder\s*\{`},
	{Name: "language.base_code", Repo: Chromium, Path: httpUtil, Kind: KindRegion, Symbol: `std::string_view GetBaseLanguageCode\(`},
	{Name: "language.expand_cases", Repo: Chromium, Path: httpUtilTest, Kind: KindCapture, Symbol: `(?s)EXPECT_EQ\(\s*"([^"]*)",\s*HttpUtil::ExpandLanguageList\(\s*"([^"]*)"\s*\)\s*\)`},
	{Name: "language.header_cases", Repo: Chromium, Path: httpUtilTest, Kind: KindCapture, Symbol: `(?s)HttpUtil::GenerateAcceptLanguageHeader\(\s*"([^"]*)"\s*\);\s*(EXPECT_(?:[^;"]|"[^"]*")*);`},
	{Name: "features.language", Repo: Chromium, Path: "components/language/core/common/language_experiments.cc", Kind: KindFeatures},
	{Name: "params.language", Repo: Chromium, Path: "components/language/core/common/language_experiments.cc", Kind: KindFeatureParams},
	{Name: "gn.enable_jxl_decoder", Repo: Chromium, Path: "third_party/blink/renderer/config.gni", Kind: KindGNArg, Symbol: "enable_jxl_decoder"},
	{Name: "gn.enable_dav1d_decoder", Repo: Chromium, Path: "media/media_options.gni", Kind: KindLines, Symbol: `enable_dav1d_decoder`},
	{Name: "features.blink", Repo: Chromium, Path: "third_party/blink/common/features.cc", Kind: KindFeatures},

	{Name: "ua.greasey_chars", Repo: Chromium, Path: userAgentUtils, Kind: KindStringList, Symbol: "greasey_chars"},
	{Name: "ua.greased_versions", Repo: Chromium, Path: userAgentUtils, Kind: KindStringList, Symbol: "greased_versions"},
	{Name: "ua.greased_brand", Repo: Chromium, Path: userAgentUtils, Kind: KindRegion, Symbol: `blink::UserAgentBrandVersion GetGreasedUserAgentBrandVersion\(`},
	{Name: "ua.shuffle", Repo: Chromium, Path: userAgentUtils, Kind: KindRegion, Symbol: `blink::UserAgentBrandList ShuffleBrandList\(`},
	{Name: "ua.brand_list", Repo: Chromium, Path: userAgentUtils, Kind: KindRegion, Symbol: `blink::UserAgentBrandList GenerateBrandVersionList\(`},
	{Name: "ua.major_version_list", Repo: Chromium, Path: userAgentUtils, Kind: KindRegion, Symbol: `GetUserAgentBrandMajorVersionListInternal\(`},
	{Name: "ua.unified_platform", Repo: Chromium, Path: userAgentUtils, Kind: KindRegion, Symbol: `std::string GetUnifiedPlatform\(\)`},
	{Name: "ua.build", Repo: Chromium, Path: userAgentUtils, Kind: KindRegion, Symbol: `std::string BuildUserAgentFromOSAndProduct\(`},
	{Name: "ua.platform_metadata", Repo: Chromium, Path: userAgentUtils, Kind: KindRegion, Symbol: `std::string GetPlatformForUAMetadata\(\)`},

	{Name: "quic.network_session", Repo: Chromium, Path: "components/network_session_configurator/browser/network_session_configurator.cc", Kind: KindFile},
	{Name: "quic.context_header", Repo: Chromium, Path: "net/quic/quic_context.h", Kind: KindFile},
	{Name: "quic.context", Repo: Chromium, Path: "net/quic/quic_context.cc", Kind: KindFile},
	{Name: "quic.session_pool", Repo: Chromium, Path: "net/quic/quic_session_pool.cc", Kind: KindFile},
	{Name: "quic.search_preconnect", Repo: Chromium, Path: preconnector, Kind: KindRegion, Symbol: `SearchEnginePreconnector::GetConnectionKeepAliveConfig\(\)\s*\{`},
	{Name: "quic.search_preconnect2", Repo: Chromium, Path: preconnector, Kind: KindRegion, Symbol: `bool SearchEnginePreconnector::SearchEnginePreconnect2Enabled\(\)`},
	{Name: "quic.search_preconnect_dse", Repo: Chromium, Path: preconnector, Kind: KindRegion, Symbol: `void SearchEnginePreconnector::PreconnectDSE\(`},
	{Name: "features.search_preconnect", Repo: Chromium, Path: preconnector, Kind: KindFeatures},
	{Name: "quic.default_versions", Repo: Chromium, Path: "net/quic/quic_context.h", Kind: KindRegion, Symbol: `DefaultSupportedQuicVersions\(\)\s*\{`},
	{Name: "quic.params", Repo: Chromium, Path: "net/quic/quic_context.h", Kind: KindRegion, Symbol: `struct NET_EXPORT QuicParams\s*\{`},
	{Name: "quic.session_ssl_config", Repo: Chromium, Path: quicSession, Kind: KindRegion, Symbol: `quic::QuicSSLConfig QuicChromiumClientSession::GetSSLConfig\(\)`},
	{Name: "quic.session_ech_mode", Repo: Chromium, Path: quicSession, Kind: KindRegion, Symbol: `EchMode GetEchModeForHost\(`},
	{Name: "quic.session_init", Repo: Chromium, Path: quicSession, Kind: KindRegion, Symbol: `QuicChromiumClientSession::QuicChromiumClientSession\(`},
	{Name: "quic.session_crypto_connect", Repo: Chromium, Path: quicSession, Kind: KindRegion, Symbol: `int QuicChromiumClientSession::CryptoConnect\(`},
	{Name: "quic.session_pool_groups", Repo: Chromium, Path: "net/quic/quic_session_pool.cc", Kind: KindLines, Symbol: `preferred_groups|SSL_GROUP_`},
	{Name: "quic.webtransport_crypto", Repo: Chromium, Path: webTransport, Kind: KindLines, Symbol: `crypto_config|preferred_groups|set_alpn|ssl_config|SSL_`},
	{Name: "quiche.versions", Repo: Quiche, Path: "quiche/quic/core/quic_versions.cc", Kind: KindLines, Symbol: `SupportedVersions\(\)\s*\{|ParsedQuicVersion::RFCv|ParsedQuicVersion::Draft`},
	{Name: "quiche.transport_params", Repo: Quiche, Path: "quiche/quic/core/crypto/transport_parameters.cc", Kind: KindRegion, Symbol: `bool SerializeTransportParameters\(const TransportParameters& in,`},
	{Name: "quiche.chaos_protector", Repo: Quiche, Path: "quiche/quic/core/quic_chaos_protector.cc", Kind: KindFile},
	{Name: "quiche.config_defaults", Repo: Quiche, Path: "quiche/quic/core/quic_config.cc", Kind: KindRegion, Symbol: `void QuicConfig::SetDefaults\(\)`},
	{Name: "quiche.quic_ssl_config", Repo: Quiche, Path: "quiche/quic/core/quic_types.h", Kind: KindRegion, Symbol: `struct QUICHE_EXPORT QuicSSLConfig\s*\{`},
	{Name: "quiche.tls_connection_config_reads", Repo: Quiche, Path: quicheTLSConnection, Kind: KindCapture, Symbol: `ssl_config_\.(\w+)`},
	{Name: "quiche.client_handshaker_config_reads", Repo: Quiche, Path: quicheClientHandshaker, Kind: KindCapture, Symbol: `ssl_config\(\)\.(\w+)`},
	{Name: "quiche.client_handshaker_calls", Repo: Quiche, Path: quicheClientHandshaker, Kind: KindCalls},
	{Name: "quiche.tls_connection_calls", Repo: Quiche, Path: quicheTLSConnection, Kind: KindCalls},
	{Name: "quiche.tls_client_connection_calls", Repo: Quiche, Path: "quiche/quic/core/crypto/tls_client_connection.cc", Kind: KindCalls},
	{Name: "quiche.flags", Repo: Quiche, Path: "quiche/common/quiche_feature_flags_list.h", Kind: KindQuicheFlags},
}
