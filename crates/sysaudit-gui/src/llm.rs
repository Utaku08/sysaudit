use crate::i18n::{Language, Translations};
use serde_json::json;
use std::time::Duration;
use sysaudit_privd::vault::VaultSecrets;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalysisMode {
    ExecutiveSummary,
    RemediationPlan,
    SecurityDeepDive,
}

impl AnalysisMode {
    pub const ALL: &'static [Self] = &[
        Self::ExecutiveSummary,
        Self::RemediationPlan,
        Self::SecurityDeepDive,
    ];

    pub fn label(self, tr: &Translations) -> &'static str {
        match self {
            Self::ExecutiveSummary => tr.ai_mode_exec,
            Self::RemediationPlan => tr.ai_mode_remediation,
            Self::SecurityDeepDive => tr.ai_mode_security,
        }
    }

    pub fn instruction(self) -> &'static str {
        match self {
            Self::ExecutiveSummary => {
                "Analyse ce rapport SysAudit (lecture seule). Ignore les faux positifs déjà classés FP. \
                 Fournis : 1) Un diagnostic global concis, 2) Les 3 à 5 actions prioritaires classées par impact, \
                 3) Les points sains à conserver."
            }
            Self::RemediationPlan => {
                "En tant qu'ingénieur systèmes Linux senior, propose un plan de remédiation étape par étape \
                 avec des commandes Bash sûres, idempotentes et réversibles (avec commande de vérification après chaque étape) \
                 uniquement pour les alertes WARN/CRIT actives de ce rapport SysAudit (ignore les FP)."
            }
            Self::SecurityDeepDive => {
                "Effectue un audit approfondi sécurité, pare-feu UFW, exposition ports, DNS/AdGuard/VPN, \
                 permissions système et durcissement noyau à partir de ce rapport SysAudit. Ignore les FP déjà justifiés."
            }
        }
    }
}

pub struct ProviderSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub default_endpoint: &'static str,
    pub requires_key: bool,
    pub models: &'static [(&'static str, &'static str)],
}

/// Catalogue à jour (novembre 2026) des principales plateformes IA et de leurs modèles API.
pub const PROVIDERS: &[ProviderSpec] = &[
    ProviderSpec {
        id: "gemini",
        display_name: "Google Gemini (AI Studio)",
        default_endpoint: "https://generativelanguage.googleapis.com/v1beta",
        requires_key: true,
        models: &[
            ("gemini-4-hydrogen", "Gemini 4 Hydrogen — Recommandé (rapide, 1M)"),
            ("gemini-4-carbon", "Gemini 4 Carbon — Raisonnement maximal / sécurité"),
            ("gemini-4-neon", "Gemini 4 Neon — Frontier polyvalent"),
            ("gemini-4-argon", "Gemini 4 Argon — Raisonnement efficient"),
            ("gemini-3.8-flash", "Gemini 3.8 Flash — Successeur 2.5 Pro"),
            ("gemini-3.5-flash-lite", "Gemini 3.5 Flash-Lite — Successeur 2.5 Flash (éco)"),
        ],
    },
    ProviderSpec {
        id: "openai",
        display_name: "OpenAI (ChatGPT API)",
        default_endpoint: "https://api.openai.com/v1/chat/completions",
        requires_key: true,
        models: &[
            ("gpt-6.2-sol", "GPT-6.2 Sol — Recommandé (usage quotidien / code)"),
            ("gpt-6.2-astra", "GPT-6.2 Astra — Flagship raisonnement maximal"),
            ("gpt-6.1-terra", "GPT-6.1 Terra — Rapide & précis"),
            ("gpt-6-luna", "GPT-6 Luna — Ultra-économique haut volume"),
        ],
    },
    ProviderSpec {
        id: "anthropic",
        display_name: "Anthropic Claude",
        default_endpoint: "https://api.anthropic.com/v1/messages",
        requires_key: true,
        models: &[
            ("claude-sonnet-5-5", "Claude Sonnet 5.5 — Recommandé (vitesse/qualité)"),
            ("claude-opus-5-5", "Claude Opus 5.5 — Analyse approfondie & code"),
            ("claude-fable-5-2", "Claude Fable 5.2 — Raisonnement complexe"),
            ("claude-haiku-5-5", "Claude Haiku 5.5 — Ultra-rapide & économique"),
        ],
    },
    ProviderSpec {
        id: "mistral",
        display_name: "Mistral AI",
        default_endpoint: "https://api.mistral.ai/v1/chat/completions",
        requires_key: true,
        models: &[
            ("mistral-large-latest", "Mistral Large 4 — Flagship européen (cybersécurité/code)"),
            ("mistral-medium-latest", "Mistral Medium — Équilibré"),
            ("mistral-small-latest", "Mistral Small — Rapide & économique"),
            ("codestral-latest", "Codestral — Spécialisé code & scripts"),
        ],
    },
    ProviderSpec {
        id: "deepseek",
        display_name: "DeepSeek",
        default_endpoint: "https://api.deepseek.com/v1/chat/completions",
        requires_key: true,
        models: &[
            ("deepseek-flash", "DeepSeek V4.1 Flash — Recommandé (rapide)"),
            ("deepseek-v4-flash", "DeepSeek V4 Flash — Agents & terminal"),
            ("deepseek-v4-pro", "DeepSeek V4 Pro — Raisonnement avancé"),
        ],
    },
    ProviderSpec {
        id: "xai",
        display_name: "xAI (Grok)",
        default_endpoint: "https://api.x.ai/v1/chat/completions",
        requires_key: true,
        models: &[
            ("grok-4.7", "Grok 4.7 — Flagship xAI"),
            ("grok-4-fast", "Grok 4 Fast — Rapide"),
            ("grok-code-fast-1", "Grok Code Fast — Spécialisé ingénierie"),
        ],
    },
    ProviderSpec {
        id: "groq",
        display_name: "Groq (Inférence Ultra-Rapide)",
        default_endpoint: "https://api.groq.com/openai/v1/chat/completions",
        requires_key: true,
        models: &[
            ("llama-3.3-70b-versatile", "Llama 3.3 70B Versatile"),
            ("openai/gpt-oss-120b", "GPT-OSS 120B"),
            ("qwen/qwen3-32b", "Qwen 3 32B"),
        ],
    },
    ProviderSpec {
        id: "openrouter",
        display_name: "OpenRouter (Multi-modèles)",
        default_endpoint: "https://openrouter.ai/api/v1/chat/completions",
        requires_key: true,
        models: &[
            ("google/gemini-4-hydrogen", "Google Gemini 4 Hydrogen"),
            ("anthropic/claude-sonnet-5.5", "Anthropic Claude Sonnet 5.5"),
            ("openai/gpt-6.2-sol", "OpenAI GPT-6.2 Sol"),
            ("deepseek/deepseek-v4.1-flash", "DeepSeek V4.1 Flash"),
            ("mistralai/mistral-large-4", "Mistral Large 4"),
        ],
    },
    ProviderSpec {
        id: "ollama",
        display_name: "Ollama (Local hors-ligne)",
        default_endpoint: "http://127.0.0.1:11434/v1/chat/completions",
        requires_key: false,
        models: &[
            ("gemma4:e4b", "Gemma 4 E4B (léger, 8 Go RAM)"),
            ("qwen3:8b", "Qwen 3 8B (local)"),
            ("llama3.3", "Llama 3.3 (local)"),
            ("mistral-small", "Mistral Small (local)"),
        ],
    },
    ProviderSpec {
        id: "custom",
        display_name: "Endpoint personnalisé (Compatible OpenAI)",
        default_endpoint: "http://127.0.0.1:1337/v1/chat/completions",
        requires_key: false,
        models: &[("local-model", "Modèle personnalisé (saisir l'ID ci-dessous)")],
    },
];

pub fn find_provider(id: &str) -> &'static ProviderSpec {
    let lower = id.trim().to_ascii_lowercase();
    PROVIDERS
        .iter()
        .find(|p| p.id == lower)
        .unwrap_or(&PROVIDERS[0])
}

pub fn default_model_for(provider_id: &str) -> &'static str {
    let spec = find_provider(provider_id);
    spec.models.first().map(|(id, _)| *id).unwrap_or("gemini-4-hydrogen")
}

/// Migre automatiquement un modèle déprécié (ex. gemini-2.5-flash) vers son successeur actif.
pub fn normalize_deprecated_model(provider_id: &str, model: &str) -> String {
    let m = model.trim();
    if m.is_empty() {
        return default_model_for(provider_id).to_string();
    }
    match m {
        "gemini-2.5-flash" => "gemini-3.5-flash-lite".to_string(),
        "gemini-2.5-pro" => "gemini-3.8-flash".to_string(),
        "gpt-4o-mini" | "gpt-4.1" => "gpt-6.2-sol".to_string(),
        "deepseek-chat" | "deepseek-reasoner" => "deepseek-flash".to_string(),
        _ => m.to_string(),
    }
}

pub fn provider_supports_custom_endpoint(provider_id: &str) -> bool {
    matches!(provider_id, "ollama" | "custom")
}

pub fn resolve_endpoint<'a>(spec: &'a ProviderSpec, custom_endpoint: Option<&'a str>) -> &'a str {
    if provider_supports_custom_endpoint(spec.id) {
        custom_endpoint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(spec.default_endpoint)
    } else {
        spec.default_endpoint
    }
}

pub fn is_local_provider(spec: &ProviderSpec, custom_endpoint: Option<&str>) -> bool {
    if !provider_supports_custom_endpoint(spec.id) {
        return false;
    }
    let ep = resolve_endpoint(spec, custom_endpoint);
    let rest = ep
        .strip_prefix("http://")
        .or_else(|| ep.strip_prefix("https://"));
    let Some(rest) = rest else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .find(']')
            .map(|idx| &authority[..=idx])
            .unwrap_or(authority)
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

pub fn validate_gemini_model(model: &str) -> Result<&str, String> {
    let m = model.trim();
    if m.is_empty() || m.len() > 128 || m.contains("..") {
        return Err("Nom de modèle Gemini invalide (vide, trop long ou '..').".to_string());
    }
    if !m
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "Nom de modèle Gemini invalide ('{}') : caractères autorisés [A-Za-z0-9._-].",
            m
        ));
    }
    Ok(m)
}

pub fn send_report_to_llm(
    secrets: &VaultSecrets,
    markdown_report: &str,
    mode: AnalysisMode,
    language: Language,
) -> Result<String, String> {
    let spec = find_provider(&secrets.provider);
    let model = normalize_deprecated_model(spec.id, &secrets.model);
    let prompt = format!(
        "{} {}\n\n{}",
        mode.instruction(),
        language.tr().ai_reply_lang_hint,
        markdown_report
    );

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(90))
        .build();

    let api_key = secrets
        .api_keys
        .get(spec.id)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    if spec.requires_key && api_key.is_none() {
        return Err(format!(
            "Clé API manquante pour {} dans le coffre-fort (onglet Réglages).",
            spec.display_name
        ));
    }

    // 1. Google Gemini API native (generateContent)
    if spec.id == "gemini" {
        let key = api_key.ok_or_else(|| "Clé API Gemini manquante.".to_string())?;
        let safe_model = validate_gemini_model(&model)?;
        let base = resolve_endpoint(spec, secrets.custom_endpoint.as_deref()).trim_end_matches('/');
        let url = format!("{}/models/{}:generateContent", base, safe_model);
        let body = json!({
            "contents": [{ "parts": [{ "text": prompt }] }]
        });
        let resp = agent
            .post(&url)
            .set("x-goog-api-key", key)
            .send_json(body)
            .map_err(|e| format!("Erreur HTTP Gemini ({}) : {}", safe_model, e))?;
        let parsed: serde_json::Value = resp
            .into_json()
            .map_err(|e| format!("Réponse JSON Gemini invalide : {}", e))?;
        let text = parsed["candidates"][0]["content"]["parts"][0]["text"]
            .as_str()
            .unwrap_or("Aucune réponse textuelle retournée par Gemini.")
            .to_string();
        return Ok(text);
    }

    // 2. Anthropic Claude API native (/v1/messages)
    if spec.id == "anthropic" {
        let key = api_key.ok_or_else(|| "Clé API Anthropic manquante.".to_string())?;
        let endpoint = resolve_endpoint(spec, secrets.custom_endpoint.as_deref());
        let body = json!({
            "model": model,
            "max_tokens": 4096,
            "system": "Tu es un ingénieur systèmes Linux expert en diagnostic forensique.",
            "messages": [
                { "role": "user", "content": prompt }
            ]
        });
        let resp = agent
            .post(endpoint)
            .set("x-api-key", key)
            .set("anthropic-version", "2023-06-01")
            .send_json(body)
            .map_err(|e| format!("Erreur HTTP Anthropic ({}) : {}", model, e))?;
        let parsed: serde_json::Value = resp
            .into_json()
            .map_err(|e| format!("Réponse JSON Anthropic invalide : {}", e))?;
        let text = parsed["content"][0]["text"]
            .as_str()
            .unwrap_or("Aucune réponse textuelle retournée par Claude.")
            .to_string();
        return Ok(text);
    }

    // 3. Plateformes compatibles OpenAI (OpenAI, Mistral, DeepSeek, xAI, Groq, OpenRouter, Ollama, Custom)
    let endpoint = resolve_endpoint(spec, secrets.custom_endpoint.as_deref());

    let mut req = agent.post(endpoint);
    if let Some(key) = api_key {
        req = req.set("Authorization", &format!("Bearer {}", key));
    }
    if spec.id == "openrouter" {
        req = req
            .set("HTTP-Referer", "https://github.com/sysaudit")
            .set("X-Title", concat!("SysAudit v", env!("CARGO_PKG_VERSION")));
    }

    let body = json!({
        "model": model,
        "messages": [
            { "role": "system", "content": "Tu es un ingénieur systèmes Linux expert en diagnostic forensique." },
            { "role": "user", "content": prompt }
        ]
    });

    let resp = req
        .send_json(body)
        .map_err(|e| format!("Erreur HTTP {} ({}) : {}", spec.display_name, model, e))?;
    let parsed: serde_json::Value = resp
        .into_json()
        .map_err(|e| format!("Réponse JSON {} invalide : {}", spec.display_name, e))?;
    let text = parsed["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("Aucune réponse textuelle retournée par le modèle.")
        .to_string();
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_endpoint_ignores_custom_for_cloud_providers() {
        let custom = Some("http://127.0.0.1:11434/v1/chat/completions");
        for id in [
            "gemini",
            "openai",
            "anthropic",
            "mistral",
            "deepseek",
            "xai",
            "groq",
            "openrouter",
        ] {
            let spec = find_provider(id);
            assert_eq!(resolve_endpoint(spec, custom), spec.default_endpoint);
        }
        assert_eq!(
            resolve_endpoint(find_provider("ollama"), custom),
            "http://127.0.0.1:11434/v1/chat/completions"
        );
        assert_eq!(
            resolve_endpoint(find_provider("custom"), Some("  http://127.0.0.1:8080/v1  ")),
            "http://127.0.0.1:8080/v1"
        );
    }

    #[test]
    fn is_local_provider_checks_host_boundary() {
        assert!(is_local_provider(find_provider("ollama"), None));
        assert!(is_local_provider(
            find_provider("custom"),
            Some("http://localhost:1337/v1/chat/completions")
        ));
        assert!(is_local_provider(
            find_provider("custom"),
            Some("http://[::1]:11434/v1")
        ));
        assert!(!is_local_provider(
            find_provider("custom"),
            Some("http://localhost.attacker.tld/v1")
        ));
        assert!(!is_local_provider(
            find_provider("custom"),
            Some("https://api.example.com/v1")
        ));
        assert!(!is_local_provider(
            find_provider("gemini"),
            Some("http://127.0.0.1:11434/v1")
        ));
    }

    #[test]
    fn validate_gemini_model_rejects_unsafe_chars() {
        assert_eq!(validate_gemini_model("gemini-4-hydrogen"), Ok("gemini-4-hydrogen"));
        assert_eq!(validate_gemini_model("gemini-3.8-flash"), Ok("gemini-3.8-flash"));
        assert!(validate_gemini_model("").is_err());
        assert!(validate_gemini_model("../models/x").is_err());
        assert!(validate_gemini_model("gemini?key=1").is_err());
        assert!(validate_gemini_model("gemini#frag").is_err());
        assert!(validate_gemini_model("a/b").is_err());
        assert!(validate_gemini_model("gemini 4").is_err());
    }
}
