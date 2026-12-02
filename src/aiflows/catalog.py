"""Built-in catalog of AI providers and runtimes.

Domain lists are suffix-matched against DNS queries / SNI-style hostnames the
agents report; process hints catch local runtimes that never resolve a public
name. The catalog seeds the ai_providers table once and admins then own the
rows (sanction, block, add their own) — re-seeding never overwrites edits.
"""
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from models.aiflow_model import AiProviders

DEFAULT_PROVIDERS = [
    {"name": "OpenAI API", "vendor": "OpenAI", "category": "llm_api",
     "domains": ["api.openai.com", "oaiusercontent.com"], "process_hints": []},
    {"name": "ChatGPT", "vendor": "OpenAI", "category": "ai_assistant",
     "domains": ["chatgpt.com", "chat.openai.com", "ab.chatgpt.com"], "process_hints": []},
    {"name": "Anthropic API", "vendor": "Anthropic", "category": "llm_api",
     "domains": ["api.anthropic.com"], "process_hints": []},
    {"name": "Claude", "vendor": "Anthropic", "category": "ai_assistant",
     "domains": ["claude.ai", "claude.com"], "process_hints": []},
    {"name": "Google Gemini", "vendor": "Google", "category": "llm_api",
     "domains": ["generativelanguage.googleapis.com", "gemini.google.com",
                 "aiplatform.googleapis.com"], "process_hints": []},
    {"name": "Azure OpenAI", "vendor": "Microsoft", "category": "llm_api",
     "domains": ["openai.azure.com", "cognitiveservices.azure.com"], "process_hints": []},
    {"name": "Microsoft Copilot", "vendor": "Microsoft", "category": "ai_assistant",
     "domains": ["copilot.microsoft.com", "sydney.bing.com"], "process_hints": []},
    {"name": "AWS Bedrock", "vendor": "Amazon", "category": "llm_api",
     "domains": ["bedrock-runtime.us-east-1.amazonaws.com", "bedrock.amazonaws.com",
                 "bedrock-runtime.ap-south-1.amazonaws.com"], "process_hints": []},
    {"name": "Hugging Face", "vendor": "Hugging Face", "category": "ml_platform",
     "domains": ["huggingface.co", "hf.co", "endpoints.huggingface.cloud"], "process_hints": []},
    {"name": "Cohere", "vendor": "Cohere", "category": "llm_api",
     "domains": ["api.cohere.ai", "api.cohere.com"], "process_hints": []},
    {"name": "Mistral", "vendor": "Mistral AI", "category": "llm_api",
     "domains": ["api.mistral.ai"], "process_hints": []},
    {"name": "Groq", "vendor": "Groq", "category": "llm_api",
     "domains": ["api.groq.com"], "process_hints": []},
    {"name": "Perplexity", "vendor": "Perplexity", "category": "ai_assistant",
     "domains": ["perplexity.ai", "api.perplexity.ai"], "process_hints": []},
    {"name": "DeepSeek", "vendor": "DeepSeek", "category": "llm_api",
     "domains": ["api.deepseek.com", "chat.deepseek.com"], "process_hints": []},
    {"name": "OpenRouter", "vendor": "OpenRouter", "category": "llm_api",
     "domains": ["openrouter.ai"], "process_hints": []},
    {"name": "GitHub Copilot", "vendor": "GitHub", "category": "ai_assistant",
     "domains": ["copilot-proxy.githubusercontent.com", "api.githubcopilot.com"],
     "process_hints": []},
    {"name": "Ollama (local)", "vendor": "Ollama", "category": "local_runtime",
     "domains": ["ollama.com", "registry.ollama.ai"],
     "process_hints": ["ollama", "ollama.exe"], "ports": [11434]},
    {"name": "LM Studio (local)", "vendor": "LM Studio", "category": "local_runtime",
     "domains": ["lmstudio.ai"], "process_hints": ["lm-studio", "lm studio.exe"],
     "ports": [1234]},
    {"name": "Pinecone", "vendor": "Pinecone", "category": "vector_db",
     "domains": ["pinecone.io", "svc.pinecone.io"], "process_hints": []},
    {"name": "Weaviate Cloud", "vendor": "Weaviate", "category": "vector_db",
     "domains": ["weaviate.cloud", "weaviate.network"], "process_hints": []},
    {"name": "Qdrant Cloud", "vendor": "Qdrant", "category": "vector_db",
     "domains": ["cloud.qdrant.io", "qdrant.tech"], "process_hints": []},
]


async def seed_providers(db: AsyncSession) -> int:
    """Insert any catalog entry that doesn't exist yet. Never updates rows."""
    existing = {r for (r,) in (await db.execute(select(AiProviders.name))).all()}
    added = 0
    for p in DEFAULT_PROVIDERS:
        if p["name"] in existing:
            continue
        db.add(AiProviders(
            name=p["name"], vendor=p.get("vendor"), category=p.get("category", "llm_api"),
            domains=p.get("domains", []), ip_prefixes=p.get("ip_prefixes", []),
            process_hints=p.get("process_hints", []), ports=p.get("ports", []),
            sanctioned=False, policy="monitor",
        ))
        added += 1
    if added:
        await db.commit()
    return added
