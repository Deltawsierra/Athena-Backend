"""How the makers of trace stores name what a person or a key may do, held to the words used here.
PURE: a table, and nothing else.

No maker whose documentation was read describes a file that lists who can read a store. So what is
handed in has one form of our own (:mod:`.trace_access`), and this table says which of its words a
maker's role stands for. It is a help for whoever fills the form in. Nothing here is applied to a
list by itself: what counts is what the list says.

Each word holds ``yes``, ``no`` or None, and None is "the pages read do not say". A role of a
customer's own making is in no table. Every page was read on :data:`READ_ON` at the address beside
it; a maker may have changed it since.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

READ_ON = "2026-12-29"
MAY = ("read", "write", "delete", "administer", "export")
Y, N, U = "yes", "no", None


def _may(read, write, delete, administer, export) -> dict:
    return dict(zip(MAY, (read, write, delete, administer, export), strict=True))


def _maker(name: str, *, part: str | None = None, words: dict | None = None, notes: tuple[str, ...] = (), read: tuple[str, ...] = ()):
    return MappingProxyType({
        "name": name, "part": part, "words": words or {}, "notes": list(notes), "read": list(read), "read_on": READ_ON if read else None})


#: ``part`` is the name the table of AI parts gives the product, or None where it has none.
MAKERS: Mapping[str, Mapping] = MappingProxyType({
    "langfuse": _maker(
        "Langfuse", part="Langfuse",
        words={
            "Owner": _may(Y, Y, Y, Y, Y), "Admin": _may(Y, Y, Y, Y, Y), "Member": _may(Y, Y, N, N, Y), "Viewer": _may(Y, N, N, N, N),
            "None": _may(U, U, U, U, U), "key: Full access": _may(Y, Y, U, Y, U), "key: Developer": _may(Y, Y, U, U, U),
            "key: Viewer": _may(Y, N, N, N, Y), "key: Application": _may(U, Y, U, U, U), "key: Scores ingestion": _may(N, Y, N, N, N)},
        notes=(
            "The role None gives nothing by itself: a role in the project or in a group may still let somebody read.",
            "A key belongs to a project or an organization and to no person: it stays when the person who made it leaves.",
            "A trace made public opens for anybody who has its link.",
            "Hosted by the customer, it keeps everything until somebody sets a number of days."),
        read=("https://langfuse.com/docs/administration/rbac", "https://langfuse.com/docs/administration/data-retention",
              "https://langfuse.com/docs/observability/features/url")),
    "langsmith": _maker(
        "LangSmith", part="LangSmith",
        words={
            "Workspace Admin": _may(Y, Y, Y, Y, U), "Workspace Editor": _may(Y, Y, N, N, U), "Workspace Viewer": _may(Y, N, N, N, U),
            "Personal access token": _may(U, U, U, U, U), "Service key": _may(U, U, U, U, U)},
        notes=(
            "A personal access token may do what its person may. A service key may do what the role given to it may.",
            "A key can be given an end when it is made.",
            "A shared trace opens for anybody who has its link, without an account.",
            "Hosted by the customer, the chart keeps traces 14 days, or 400 days for those kept long, unless it is set otherwise."),
        read=("https://docs.langchain.com/langsmith/rbac", "https://docs.langchain.com/langsmith/administration-overview",
              "https://docs.langchain.com/langsmith/manage-trace", "https://docs.langchain.com/langsmith/self-host-ttl")),
    "phoenix": _maker(
        "Arize Phoenix", part="Phoenix",
        words={"Admin": _may(Y, Y, Y, Y, U), "Member": _may(Y, Y, Y, N, U), "Viewer": _may(Y, N, N, N, U),
               "System key": _may(U, U, U, U, U), "User key": _may(U, U, U, U, U)},
        notes=(
            "A system key belongs to no person and stays when the admin who made it is removed. A user key goes with its user.",
            "It keeps everything until somebody sets a rule.",
            "Whether sign-in is switched on at all is a setting of whoever hosts it."),
        read=("https://arize.com/docs/phoenix/self-hosting/features/authentication",
              "https://arize.com/docs/phoenix/settings/data-retention")),
    "helicone": _maker(
        "Helicone",
        words={"Public key": _may(N, Y, U, U, U), "Secret key": _may(Y, Y, U, U, U)},
        notes=(
            "What each role of a person may do was not found in its documentation.",
            "A request can be sent so that its text is not stored."),
        read=("https://docs.helicone.ai/faq/secret-vs-public-key", "https://docs.helicone.ai/features/advanced-usage/omit-logs")),
    "grafana_tempo": _maker(
        "Grafana with Tempo",
        words={"Viewer": _may(Y, U, U, N, U), "Editor": _may(Y, U, U, N, U), "Admin": _may(Y, U, U, Y, U)},
        notes=(
            "These are Grafana's roles. Tempo separates tenants by a header in the request, so whoever reaches Tempo itself is a "
            "question of the network and of what stands before it.",
            "A dashboard shared externally opens for anybody who has its address.",
            "Tempo keeps blocks 336 hours, which is 14 days, unless it is set otherwise."),
        read=("https://grafana.com/docs/grafana/latest/administration/roles-and-permissions/",
              "https://grafana.com/docs/grafana/latest/visualizations/dashboards/share-dashboards-panels/shared-dashboards/",
              "https://grafana.com/docs/tempo/latest/operations/manage-advanced-systems/multitenancy/",
              "https://grafana.com/docs/tempo/latest/configuration/")),
    "datadog": _maker(
        "Datadog",
        words={"llm_observability_read": _may(Y, U, U, U, U), "llm_observability_write": _may(U, Y, U, U, U)},
        notes=(
            "These are permissions, and a role holds several.",
            "Its Last used day of a key covers the past 30 days, or 90 with its audit trail: a key without one there was not "
            "necessarily never used.",
            "Traces are kept 15 days, or 30, 60 or 90 with an add-on."),
        read=("https://docs.datadoghq.com/account_management/rbac/permissions/",
              "https://docs.datadoghq.com/account_management/api-app-keys/",
              "https://docs.datadoghq.com/llm_observability/data_governance/")),
    "own_database": _maker(
        "A database of the customer's own",
        words={"SELECT": _may(Y, U, U, U, Y), "INSERT": _may(U, Y, U, U, U), "UPDATE": _may(U, Y, U, U, U),
               "DELETE": _may(U, U, Y, U, U), "TRUNCATE": _may(U, U, Y, U, U)},
        notes=("These are PostgreSQL's privileges on a table. Its owner and a superuser are held by none of them.",),
        read=("https://www.postgresql.org/docs/current/ddl-priv.html",)),
    "mlflow": _maker("MLflow", part="MLflow", notes=("Its documentation was not read for this table.",)),
    "another": _maker("Another store", notes=("Say what each person and key may do as its maker describes it.",)),
})


def served() -> list[dict]:
    return [{"product": key, **{name: said for name, said in one.items() if name != "part"}} for key, one in MAKERS.items()]
