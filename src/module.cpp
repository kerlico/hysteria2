// Hysteria 2 module entry point: QUIC/HTTP3 inbound (`hy2` / `hysteria2`) and
// landing. See docs/design.md.

#include "kerlico/module/module.hpp"
#include "hy2.hpp"

namespace kerlico::modules {

namespace {

using namespace kerlico::modjson;

Hy2Congestion parse_congestion(const std::string& v) {
    if (v == "bbr" || v == "bbr1") return Hy2Congestion::Bbr;
    if (v == "cubic") return Hy2Congestion::Cubic;
    return Hy2Congestion::Bbr3;
}

Hy2LossMode parse_loss_mode(const std::string& v) {
    if (v == "regular" || v == "low") return Hy2LossMode::Regular;
    if (v == "high") return Hy2LossMode::High;
    return Hy2LossMode::Medium;
}

std::unique_ptr<InboundNode> make_inbound(const InboundSpec& spec, Outbound& outbound,
                                          Stats& stats, std::string& error) {
    const json& s = spec.settings;
    std::string cert;
    std::string key;
    try {
        cert = pem_or_file(str(s, "certificate", "certificateFile"));
        key = pem_or_file(str(s, "privateKey", "keyFile"));
    } catch (const std::exception& e) {
        error = e.what();
        return nullptr;
    }
    if (cert.empty() || key.empty()) {
        error = "certificate and privateKey are required";
        return nullptr;
    }
    auto inbound = std::make_unique<Hy2Inbound>(spec.tag, outbound, stats);
    std::string obfs = str(s, "obfsPassword", "obfs");
    if (!obfs.empty()) inbound->set_obfs_password(obfs);
    inbound->set_congestion(parse_congestion(str(s, "congestion", "cc")),
                            parse_loss_mode(str(s, "lossMode", "bbr3LossMode")));
    for (const auto& account : spec.accounts) {
        std::string pw = account.password.empty() ? str(account.fields, "auth") : account.password;
        if (!inbound->add_user({account.email, pw})) {
            error = "invalid or duplicate user credentials";
            return nullptr;
        }
    }
    if (!inbound->listen(spec.listen, spec.port, cert, key, boolean(s, "allowUdp", true))) {
        error = "listen failed";
        return nullptr;
    }
    Hy2Inbound* ptr = inbound.get();
    UserOps ops;
    ops.add = [ptr](const std::string& email, const Settings& us) {
        std::string pw = setting(us, "password", "pass");
        if (pw.empty()) pw = setting(us, "auth");
        return ptr->add_user({email, std::move(pw)});
    };
    ops.remove = [ptr](const std::string& email) { return ptr->remove_user(email); };
    return std::make_unique<OwnedInboundNode<Hy2Inbound>>(std::move(inbound), std::move(ops));
}

LandFn make_landing(const LandingSpec& spec, std::string& error) {
    const json& s = spec.settings;
    Hy2LandingConfig cfg;
    cfg.address = spec.address;
    cfg.port = spec.port;
    cfg.password = str(s, "password", "auth");
    cfg.server_name = str(s, "serverName", "sni");
    cfg.insecure = boolean(s, "insecure", false);
    try {
        cfg.ca_pem = pem_or_file(str(s, "ca", "caCertificate"));
    } catch (const std::exception& e) {
        error = e.what();
        return {};
    }
    cfg.obfs_password = str(s, "obfsPassword", "obfs");
    cfg.congestion = parse_congestion(str(s, "congestion", "cc"));
    cfg.loss_mode = parse_loss_mode(str(s, "lossMode", "bbr3LossMode"));
    cfg.dns = spec.dns;
    if (cfg.password.empty()) {
        error = "password is required";
        return {};
    }
    return make_hy2_landing(std::move(cfg));
}

}  // namespace

const ProtocolModule& hysteria2() {
    static const ProtocolModule module{
        "hysteria2", {"hy2", "hysteria2"}, make_inbound, make_landing};
    return module;
}

}  // namespace kerlico::modules
