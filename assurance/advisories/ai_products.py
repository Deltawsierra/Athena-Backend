"""Which components are part of an AI stack, by the exact id a package index gives them.

A table of ids and nothing else: no version, no advisory and no opinion. Whether a version is
on a published warning is what the advisory copies say (:mod:`.readings`), and an id that is
not here is a component like any other, still read against them.

``part`` is ``whole`` where the package is the product, and ``client`` where it only talks to
one: the version of a client says nothing of the server it talks to.

**No row has been checked against its index by a person yet** (:data:`CHECKED`). A wrong id
matches nothing, so the worst it does is leave a product out.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import NamedTuple

from .product_ids import folded

AGENT_FRAMEWORK, GATEWAY, VECTOR_STORE = "agent_framework", "gateway", "vector_store"
TRACE_STORE, MODEL_SERVER, TOOL_PROTOCOL = "trace_store", "model_server", "tool_protocol"
KINDS = (AGENT_FRAMEWORK, TOOL_PROTOCOL, GATEWAY, VECTOR_STORE, TRACE_STORE, MODEL_SERVER)
WHOLE, CLIENT = "whole", "client"
#: The day a person held every row to its package index, or None.
CHECKED: str | None = None


class Product(NamedTuple):
    product: str  #: what people call it
    kind: str
    part: str


_ROWS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("LangChain", AGENT_FRAMEWORK, WHOLE, (
        "pkg:pypi/langchain", "pkg:pypi/langchain-core", "pkg:pypi/langchain-community",
        "pkg:pypi/langchain-text-splitters", "pkg:npm/langchain", "pkg:npm/%40langchain/core",
        "pkg:npm/%40langchain/community")),
    ("LangGraph", AGENT_FRAMEWORK, WHOLE, (
        "pkg:pypi/langgraph", "pkg:pypi/langgraph-checkpoint", "pkg:pypi/langgraph-checkpoint-sqlite",
        "pkg:pypi/langgraph-checkpoint-postgres", "pkg:pypi/langgraph-prebuilt", "pkg:npm/%40langchain/langgraph")),
    ("LlamaIndex", AGENT_FRAMEWORK, WHOLE, (
        "pkg:pypi/llama-index", "pkg:pypi/llama-index-core", "pkg:npm/llamaindex")),
    ("CrewAI", AGENT_FRAMEWORK, WHOLE, ("pkg:pypi/crewai", "pkg:pypi/crewai-tools")),
    ("AutoGen", AGENT_FRAMEWORK, WHOLE, (
        "pkg:pypi/autogen-agentchat", "pkg:pypi/autogen-core", "pkg:pypi/autogen-ext", "pkg:pypi/pyautogen")),
    ("Semantic Kernel", AGENT_FRAMEWORK, WHOLE, ("pkg:pypi/semantic-kernel",)),
    ("Haystack", AGENT_FRAMEWORK, WHOLE, ("pkg:pypi/haystack-ai",)),
    ("Pydantic AI", AGENT_FRAMEWORK, WHOLE, ("pkg:pypi/pydantic-ai", "pkg:pypi/pydantic-ai-slim")),
    ("smolagents", AGENT_FRAMEWORK, WHOLE, ("pkg:pypi/smolagents",)),
    ("DSPy", AGENT_FRAMEWORK, WHOLE, ("pkg:pypi/dspy", "pkg:pypi/dspy-ai")),
    ("Mastra", AGENT_FRAMEWORK, WHOLE, ("pkg:npm/%40mastra/core",)),
    ("Model Context Protocol", TOOL_PROTOCOL, WHOLE, (
        "pkg:pypi/mcp", "pkg:pypi/fastmcp", "pkg:npm/%40modelcontextprotocol/sdk")),
    ("LiteLLM", GATEWAY, WHOLE, ("pkg:pypi/litellm",)),
    ("Chroma", VECTOR_STORE, WHOLE, ("pkg:pypi/chromadb",)),
    ("Chroma", VECTOR_STORE, CLIENT, ("pkg:pypi/chromadb-client", "pkg:npm/chromadb")),
    ("LanceDB", VECTOR_STORE, WHOLE, ("pkg:pypi/lancedb",)),
    ("Faiss", VECTOR_STORE, WHOLE, ("pkg:pypi/faiss-cpu",)),
    ("Milvus", VECTOR_STORE, CLIENT, ("pkg:pypi/pymilvus",)),
    ("Qdrant", VECTOR_STORE, CLIENT, ("pkg:pypi/qdrant-client", "pkg:npm/%40qdrant/js-client-rest")),
    ("Weaviate", VECTOR_STORE, CLIENT, ("pkg:pypi/weaviate-client", "pkg:npm/weaviate-client")),
    ("Pinecone", VECTOR_STORE, CLIENT, ("pkg:pypi/pinecone", "pkg:npm/%40pinecone-database/pinecone")),
    ("pgvector", VECTOR_STORE, CLIENT, ("pkg:pypi/pgvector",)),
    ("Phoenix", TRACE_STORE, WHOLE, ("pkg:pypi/arize-phoenix",)),
    ("MLflow", TRACE_STORE, WHOLE, ("pkg:pypi/mlflow",)),
    ("MLflow", TRACE_STORE, CLIENT, ("pkg:pypi/mlflow-skinny",)),
    ("Langfuse", TRACE_STORE, CLIENT, ("pkg:pypi/langfuse", "pkg:npm/langfuse")),
    ("LangSmith", TRACE_STORE, CLIENT, ("pkg:pypi/langsmith", "pkg:npm/langsmith")),
    ("vLLM", MODEL_SERVER, WHOLE, ("pkg:pypi/vllm",)),
    ("SGLang", MODEL_SERVER, WHOLE, ("pkg:pypi/sglang",)),
    ("Ray", MODEL_SERVER, WHOLE, ("pkg:pypi/ray",)),
    ("llama.cpp", MODEL_SERVER, WHOLE, ("pkg:pypi/llama-cpp-python",)),
    ("Ollama", MODEL_SERVER, CLIENT, ("pkg:pypi/ollama", "pkg:npm/ollama")),
)
PRODUCTS: Mapping[str, Product] = MappingProxyType(
    {folded(one): Product(name, kind, part) for name, kind, part, ids in _ROWS for one in ids}
)


def product_of(product_id: str) -> Product | None:
    return PRODUCTS.get(folded(product_id))
