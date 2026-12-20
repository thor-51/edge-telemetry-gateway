// A throwaway PKI for the TLS tests: CAs and certificates built with
// OpenSSL's API and written as PEM files to a temporary directory, so each
// test can get exactly the (good or broken) certificate it needs.
#pragma once

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <sys/stat.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "etg/tls.hpp"

namespace etg_test {

struct KeyFree {
    void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); }
};
struct CertFree {
    void operator()(X509* c) const { X509_free(c); }
};
using KeyPtr = std::unique_ptr<EVP_PKEY, KeyFree>;
using CertPtr = std::unique_ptr<X509, CertFree>;

// A CA's key and certificate, kept in memory for signing.
struct Issuer {
    KeyPtr key;
    CertPtr cert;
    std::string cert_file;
};

struct CertSpec {
    enum class Kind { Server, Client };
    Kind kind = Kind::Client;
    std::string cn;
    std::vector<std::string> sans;  // "IP:127.0.0.1", "DNS:localhost"
    long not_before_s = -60;        // relative to now
    long not_after_s = 86400;
};

class TestPki {
public:
    TestPki() {
        char tmpl[] = "/tmp/etg-tls-XXXXXX";
        if (::mkdtemp(tmpl) == nullptr) throw std::runtime_error("mkdtemp failed");
        dir_ = tmpl;
        ca_ = make_ca("ca", "etg test CA");
    }
    ~TestPki() {
        std::error_code ec;
        std::filesystem::remove_all(dir_, ec);
    }
    TestPki(const TestPki&) = delete;
    TestPki& operator=(const TestPki&) = delete;

    const std::string& ca_file() const { return ca_.cert_file; }

    // A second, unrelated CA: its certificates must be rejected.
    Issuer make_ca(const std::string& name, const std::string& cn) {
        Issuer ca;
        ca.key = new_key();
        ca.cert = build(ca.key.get(), cn, nullptr, nullptr,
                        {"basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign"}, -60, 86400);
        ca.cert_file = write_cert(name, ca.cert.get());
        return ca;
    }

    // Issues a certificate; returns {cert, key} file paths.
    etg::tls::Files issue(const std::string& name, const CertSpec& spec, const Issuer* signer = nullptr) {
        const Issuer& by = signer != nullptr ? *signer : ca_;
        KeyPtr key = new_key();
        std::vector<std::string> ext = {"basicConstraints=critical,CA:FALSE",
                                        "keyUsage=critical,digitalSignature",
                                        spec.kind == CertSpec::Kind::Server ? "extendedKeyUsage=serverAuth"
                                                                            : "extendedKeyUsage=clientAuth"};
        if (!spec.sans.empty()) {
            std::string s = "subjectAltName=";
            for (std::size_t i = 0; i < spec.sans.size(); ++i) s += (i ? "," : "") + spec.sans[i];
            ext.push_back(s);
        }
        CertPtr cert = build(key.get(), spec.cn, by.key.get(), by.cert.get(), ext, spec.not_before_s, spec.not_after_s);
        etg::tls::Files f;
        f.ca = ca_.cert_file;
        f.cert = write_cert(name, cert.get());
        f.key = write_key(name, key.get());
        return f;
    }

    // The usual pair: a collector for 127.0.0.1 and a device certificate.
    etg::tls::Files collector() {
        return issue("collector", {CertSpec::Kind::Server, "etg collector", {"IP:127.0.0.1", "DNS:localhost"}});
    }
    etg::tls::Files device(int id) {
        return issue("device-" + std::to_string(id),
                     {CertSpec::Kind::Client, std::string(etg::tls::kDeviceCnPrefix) + std::to_string(id), {}});
    }

    std::string path(const std::string& file) const { return dir_ + "/" + file; }
    const std::string& dir() const { return dir_; }

private:
    static KeyPtr new_key() {
        KeyPtr k(EVP_EC_gen("P-256"));
        if (!k) throw std::runtime_error("EVP_EC_gen failed");
        return k;
    }

    static CertPtr build(EVP_PKEY* key, const std::string& cn, EVP_PKEY* signer_key, X509* signer_cert,
                         const std::vector<std::string>& exts, long not_before_s, long not_after_s) {
        static long serial = 1;
        CertPtr c(X509_new());
        X509_set_version(c.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(c.get()), serial++);
        X509_gmtime_adj(X509_getm_notBefore(c.get()), not_before_s);
        X509_gmtime_adj(X509_getm_notAfter(c.get()), not_after_s);
        X509_NAME* name = X509_get_subject_name(c.get());
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8, reinterpret_cast<const unsigned char*>(cn.c_str()), -1,
                                   -1, 0);
        X509* issuer = signer_cert != nullptr ? signer_cert : c.get();  // self-signed CA
        X509_set_issuer_name(c.get(), X509_get_subject_name(issuer));
        X509_set_pubkey(c.get(), key);
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, issuer, c.get(), nullptr, nullptr, 0);
        for (const std::string& e : exts) {
            const auto eq = e.find('=');
            X509_EXTENSION* ext = X509V3_EXT_conf(nullptr, &ctx, e.substr(0, eq).c_str(), e.substr(eq + 1).c_str());
            if (ext == nullptr) throw std::runtime_error("bad extension " + e);
            X509_add_ext(c.get(), ext, -1);
            X509_EXTENSION_free(ext);
        }
        if (X509_sign(c.get(), signer_key != nullptr ? signer_key : key, EVP_sha256()) == 0) {
            throw std::runtime_error("X509_sign failed");
        }
        return c;
    }

    std::string write_cert(const std::string& name, X509* cert) const {
        const std::string p = path(name + ".crt");
        std::FILE* f = std::fopen(p.c_str(), "w");
        PEM_write_X509(f, cert);
        std::fclose(f);
        return p;
    }
    std::string write_key(const std::string& name, EVP_PKEY* key) const {
        const std::string p = path(name + ".key");
        std::FILE* f = std::fopen(p.c_str(), "w");
        PEM_write_PrivateKey(f, key, nullptr, nullptr, 0, nullptr, nullptr);
        std::fclose(f);
        ::chmod(p.c_str(), 0600);  // private keys must not be readable by others
        return p;
    }

    std::string dir_;
    Issuer ca_;
};

}  // namespace etg_test
