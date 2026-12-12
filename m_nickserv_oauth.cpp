/*
 * m_nickserv_oauth.cpp
 * 2026 Jean "reverse" Chevronnet
 * 
 * Module for Anope IRC Services v2.1
 * Adds IDENTIFYOAUTH command to NickServ for JWT-based authentication
 * 
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License.
 */

/// BEGIN CMAKE
/// find_package(OpenSSL REQUIRED)
/// target_link_libraries(${SO} PUBLIC OpenSSL::Crypto OpenSSL::SSL)
/// END CMAKE

#include "module.h"
#include <jwt-cpp/jwt.h>
#include <openssl/evp.h>

static Module *me;

class CommandNSIdentifyOAuth final : public Command
{
public:
    // Raw HMAC key bytes (Base64-decoded from jwt_secret in modules.conf).
    // Kept as std::string so binary bytes are never truncated by c_str().
    std::string jwt_key;
    Anope::string jwt_issuer;

    CommandNSIdentifyOAuth(Module *creator)
        : Command(creator, "nickserv/identifyoauth", 2, 2)
    {
        this->SetDesc(_("Identify to services using an OAuth/JWT token"));
        this->SetSyntax(_("\037nickname\037 \037token\037"));
        this->AllowUnregistered(true);
    }

    // Usually the account isn't found because the user has never identified
    // with their password yet, so point them at regular IDENTIFY.
    void SendIdentifyHint(CommandSource &source, const Anope::string &username)
    {
        source.Reply(_("If you have not done so yet, please identify with your password first:\n"
                       "\002/msg %s IDENTIFY %s \037password\037\002"),
                     source.service->nick.c_str(), username.c_str());
    }

    void Execute(CommandSource &source, const std::vector<Anope::string> &params) override
    {
        const Anope::string &username = params[0];
        const Anope::string &token = params[1];

        User *u = source.GetUser();
        BotInfo *bi = Config->GetClient("NickServ");

        if (!u || !bi)
            return;

        Log(LOG_COMMAND, source, this) << "to authenticate as " << username << " using OAuth token";

        // Without a key we cannot verify signatures, so accepting tokens
        // would let anyone forge one. Refuse instead.
        if (this->jwt_key.empty())
        {
            source.Reply(_("OAuth authentication is not available."));
            Log(me, "oauth") << u->GetMask() << " tried to IDENTIFYOAUTH as \002" << username
                             << "\002 but jwt_secret is not configured";
            return;
        }

        // Find the account
        NickAlias *na = NickAlias::Find(username);
        if (!na)
        {
            source.Reply(_("Account \002%s\002 is not registered."), username.c_str());
            this->SendIdentifyHint(source, username);
            Log(me, "oauth") << u->GetMask() << " tried to IDENTIFYOAUTH as \002" << username << "\002 but account does not exist";
            u->BadPassword();
            return;
        }

        NickCore *nc = na->nc;
        if (!nc)
        {
            source.Reply(_("Account \002%s\002 is not registered."), username.c_str());
            this->SendIdentifyHint(source, username);
            u->BadPassword();
            return;
        }

        // Check if account is suspended
        if (nc->HasExt("NS_SUSPENDED"))
        {
            source.Reply(_("Your account has been suspended."));
            Log(me, "oauth") << u->GetMask() << " tried to IDENTIFYOAUTH as suspended account \002" << username << "\002";
            u->BadPassword();
            return;
        }

        // Validate JWT token
        try
        {
            std::string token_str(token.c_str());
            auto decoded = jwt::decode(token_str);

            // Verify signature (HS256 only), expiry and issuer. jwt-cpp checks
            // exp/nbf/iat itself during verify() and throws if the token is
            // expired or not yet valid.
            auto verifier = jwt::verify()
                .allow_algorithm(jwt::algorithm::hs256{this->jwt_key})
                .leeway(30); // seconds of clock skew tolerance

            // If an issuer is configured, it is mandatory: tokens with a
            // missing or different "iss" claim are rejected.
            if (!this->jwt_issuer.empty())
                verifier.with_issuer(this->jwt_issuer.str());

            verifier.verify(decoded);

            // Require an expiry so a leaked token can't be used forever.
            if (!decoded.has_expires_at())
            {
                source.Reply(_("Invalid or malformed OAuth token."));
                Log(me, "oauth") << u->GetMask() << " tried to IDENTIFYOAUTH as \002" << username
                                 << "\002 with a token that has no expiry (exp) claim";
                u->BadPassword();
                return;
            }

            // Extract username from the (now verified) token
            std::string token_username;
            if (decoded.has_payload_claim("sub"))
                token_username = decoded.get_payload_claim("sub").as_string();
            else if (decoded.has_payload_claim("name"))
                token_username = decoded.get_payload_claim("name").as_string();
            else if (decoded.has_payload_claim("username"))
                token_username = decoded.get_payload_claim("username").as_string();

            // A token must name the account it was issued for; otherwise any
            // valid token could be used to identify as any nickname.
            if (token_username.empty())
            {
                source.Reply(_("Invalid or malformed OAuth token."));
                Log(me, "oauth") << u->GetMask() << " tried to IDENTIFYOAUTH as \002" << username
                                 << "\002 with a token that has no username claim";
                u->BadPassword();
                return;
            }

            // Verify token username matches requested username
            if (!Anope::string(token_username).equals_ci(username))
            {
                source.Reply(_("Token username does not match requested account."));
                Log(me, "oauth") << u->GetMask() << " tried to IDENTIFYOAUTH as \002" << username
                                 << "\002 but token is for \002" << token_username << "\002";
                u->BadPassword();
                return;
            }

            // Token is valid - identify the user
            u->Identify(na);
            
            source.Reply(_("Password accepted - you are now recognized."));
            Log(me, "oauth") << u->GetMask() << " successfully identified to account \002" << nc->display << "\002 using OAuth";
            
            // If the user's current nickname matches the account, update display
            if (u->nick.equals_ci(nc->display))
            {
                Configuration::Block modconf = Config->GetModule("ns_identify");
                if (modconf.Get<bool>("modeonid", "yes"))
                {
                    // Set correct modes in channels
                    for (const auto &[_, cc] : u->chans)
                    {
                        Channel *c = cc->chan;
                        if (c)
                            c->SetCorrectModes(u, true);
                    }
                }
                
                // Apply configured user modes on identify
                const Anope::string &modesonid = modconf.Get<const Anope::string>("modesonid");
                if (!modesonid.empty())
                    u->SetModes(bi, modesonid);
            }

            FOREACH_MOD(OnNickIdentify, (u));
        }
        catch (const jwt::error::token_verification_exception &e)
        {
            source.Reply(_("Invalid or malformed OAuth token."));
            Log(me, "oauth") << u->GetMask() << " failed JWT verification for \002" << username 
                             << "\002: " << e.what();
            u->BadPassword();
        }
        catch (const std::exception &e)
        {
            source.Reply(_("OAuth authentication failed: Invalid token."));
            Log(me, "oauth") << u->GetMask() << " IDENTIFYOAUTH error for \002" << username 
                             << "\002: " << e.what();
            u->BadPassword();
        }
    }

    bool OnHelp(CommandSource &source, const Anope::string &subcommand) override
    {
        source.Reply(" ");
        source.Reply(_("Authenticate to services using a JWT OAuth token obtained from\n"
                       "the web interface. This command is typically used automatically\n"
                       "by web chat clients and should not be used manually."));
        source.Reply(" ");
        source.Reply(_("Syntax: \002IDENTIFYOAUTH \037nickname\037 \037token\037\002"));
        source.Reply(" ");
        source.Reply(_("Example:"));
        source.Reply(_("  /msg NickServ IDENTIFYOAUTH YourNick eyJhbGc..."));
        return true;
    }

    void OnServHelp(CommandSource &source, HelpWrapper &help) override
    {
        source.Reply(_("    IDENTIFYOAUTH  Identify using an OAuth token"));
    }

    void OnSyntaxError(CommandSource &source, const Anope::string &subcommand) override
    {
        source.Reply(_("Syntax: \002IDENTIFYOAUTH \037nickname\037 \037token\037\002"));
        source.Reply(_("Type \002/msg %s HELP IDENTIFYOAUTH\002 for more information."), source.service->nick.c_str());
    }
};

class ModuleNSIdentifyOAuth final : public Module
{
private:
    CommandNSIdentifyOAuth commandnsidentifyoauth;

public:
    ModuleNSIdentifyOAuth(const Anope::string &modname, const Anope::string &creator)
        : Module(modname, creator, EXTRA | VENDOR)
        , commandnsidentifyoauth(this)
    {
        me = this;
    }

    void OnReload(Configuration::Conf &conf) override
    {
        Configuration::Block &config = conf.GetModule(this);
        
        // Read JWT configuration from module config
        Anope::string jwt_secret = config.Get<const Anope::string>("jwt_secret", "");
        Anope::string jwt_issuer = config.Get<const Anope::string>("jwt_issuer", "");
        
        // jwt_secret is Base64-encoded (same value as Django's EXTJWT_SECRET).
        // Django signs with base64.b64decode(EXTJWT_SECRET), so we must verify
        // with the decoded bytes, not the Base64 text itself.
        std::string jwt_key;
        if (!jwt_secret.empty())
        {
            try
            {
                jwt_key = jwt::base::decode<jwt::alphabet::base64>(jwt_secret.str());
            }
            catch (const std::exception &e)
            {
                throw ConfigException(this->name + ": jwt_secret is not valid Base64: " + e.what());
            }
        }

        // Update command with new config
        commandnsidentifyoauth.jwt_key = jwt_key;
        commandnsidentifyoauth.jwt_issuer = jwt_issuer;

        if (jwt_key.empty())
        {
            Log(this) << "Warning: jwt_secret not configured - IDENTIFYOAUTH will refuse all tokens";
        }

        Log(this) << "IDENTIFYOAUTH command loaded (JWT verification: "
                  << (jwt_key.empty() ? "NOT CONFIGURED" : "enabled")
                  << ", key length: " << jwt_key.length() << " bytes)";
    }
};

MODULE_INIT(ModuleNSIdentifyOAuth)
