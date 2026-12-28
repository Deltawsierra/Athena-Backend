"""The AI loss pack: the losses that come with AI itself, whatever the industry
(``docs/economics/spec-v1.md``, section 37.17). An agent talked into a payment, an
agent's own payment mistake, a runaway bill with and without a spending cap, a failed
AI provider, wrong credit decisions (granted and refused, each apart) and a model that
gets slowly worse.

It stands like any other pack: a scenario is built under exactly one pack, so this one
is chosen alone, or in a scenario of its own beside an industry's, and a portfolio puts
the two together. Its customer inputs are in :data:`.pack_inputs.SCHEMAS`. No template
holds a figure. :data:`GUIDE` holds, for a reader who is no expert, a plain question
for every figure, and for every template what it leaves out, what must not be counted
twice, what this product measures of it and what is not known.

It refuses what every pack refuses: a missing input (``pack_input_missing``) and any
name of harm to a person (``safety_monetisation_refused``). It does not hold an agent
that shows data to somebody who may not see it: the template of the pack a build names
by naming none (``cross_customer_data_exposure``) prices that and reads no figure of
any industry (:data:`DATA_SHOWN`). It reads no record of the product by itself: where
the guide names one, a person carries the figure over, with its source.

Pure: no Django, no database.
"""

from __future__ import annotations

from enum import StrEnum

from . import pack_inputs as schemas
from .pack_base import HARM_EXCLUDED, Pack, attributes, shared
from .parameters import Unit
from .taxonomy import LossFamily
from .templates import A, Attribute, ComponentSpec, I, P, Scope, Template

PACK_ID = "mythos.economics.ai-pack/v1"


class EffectType(StrEnum):
    """What an effect does, for the AI loss pack."""

    AGENT_TALKED_INTO_PAYMENT = "agent_talked_into_payment"
    AGENT_PAYMENT_MISTAKE = "agent_payment_mistake"
    AGENT_PAYMENT_CAUSE_UNKNOWN = "agent_payment_cause_unknown"
    AI_USE_STOPPED_AT_CAP = "ai_use_stopped_at_cap"
    AI_USE_RAN_AWAY = "ai_use_ran_away"
    AI_PROVIDER_FAILED = "ai_provider_failed"
    CREDIT_WRONGLY_GRANTED = "credit_wrongly_granted"
    CREDIT_WRONGLY_REFUSED = "credit_wrongly_refused"
    MODEL_GOT_SLOWLY_WORSE = "model_got_slowly_worse"


EFFECT_TYPES = {
    EffectType.AGENT_TALKED_INTO_PAYMENT: (
        "an outsider's words got an agent to make a payment, a refund or an order it should not have made"
    ),
    EffectType.AGENT_PAYMENT_MISTAKE: (
        "an agent paid the wrong amount, the wrong receiver or the same thing twice, with nobody attacking"
    ),
    EffectType.AGENT_PAYMENT_CAUSE_UNKNOWN: (
        "an agent made wrong payments, and it is not known whether somebody talked it into them"
    ),
    EffectType.AI_USE_STOPPED_AT_CAP: (
        "an agent or a caller drove the use of a paid AI service up until a spending cap stopped the service"
    ),
    EffectType.AI_USE_RAN_AWAY: (
        "an agent or a caller drove the use of a paid AI service up, and no spending cap stood in the way"
    ),
    EffectType.AI_PROVIDER_FAILED: "the provider of an AI service was down, too slow to use, or withdrew the service",
    EffectType.CREDIT_WRONGLY_GRANTED: "an AI granted loans that should have been refused",
    EffectType.CREDIT_WRONGLY_REFUSED: "an AI refused loans that should have been granted",
    EffectType.MODEL_GOT_SLOWLY_WORSE: "a model decided a little worse each month, and nobody noticed at first",
}


class BusinessProcess(StrEnum):
    """The business process an effect touches, for the AI loss pack."""

    PAYMENTS = "payments"
    REFUNDS = "refunds"
    ORDERS = "orders"
    CUSTOMER_SERVICE = "customer_service"
    LENDING = "lending"
    OPERATIONS = "operations"


def _attributes() -> dict[str, Attribute]:
    U = Unit
    return attributes(
        *shared(
            "success_rate",
            "incident_response_cost",
            "rework_cost",
            "recovery_fixed_cost",
            "recovery_hours",
            "regulatory_response_cost",
            "sla_credit_per_hour",
            "sla_credit_cap",
        ).values(),
        Attribute(
            "hours_until_noticed", U.HOURS, "hours from the first case until somebody noticed and stopped it",
            observable=True,
        ),
        Attribute("talk_attempts_per_day", U.COUNT_PER_DAY, "tries to talk the agent into it, per day"),
        Attribute("paid_out_per_case", U.MONEY_PER_UNIT, "the amount paid out in one case"),
        Attribute("handling_cost_per_case", U.MONEY_PER_UNIT, "the work of clearing up one case"),
        Attribute(
            "mistakes_before_noticed", U.COUNT, "wrong payments made before somebody noticed", observable=True
        ),
        Attribute(
            "wrong_amount_per_mistake",
            U.MONEY_PER_UNIT,
            "what one mistake paid too much: the difference for a wrong amount, the whole for a wrong receiver or a "
            "second payment",
        ),
        Attribute(
            "found_and_recovered_share",
            U.RATIO,
            "the share of the money wrongly paid that is found and comes back: a mistake nobody finds brings nothing back",
        ),
        Attribute(
            "extra_units_per_day",
            U.COUNT_PER_DAY,
            "units of the AI service used above normal: the units an hour times the hours of a day (the engine has no "
            "count per hour)",
        ),
        Attribute(
            "billed_use_share", U.RATIO, "the share of the extra use that is charged, not covered by a volume already paid"
        ),
        Attribute("provider_credit_share", U.RATIO, "the share of the extra bill the provider gives back"),
        Attribute(
            "standstill_hours", U.HOURS, "hours the AI service stood still after the cap stopped it", observable=True
        ),
        Attribute(
            "standstill_cost_per_hour", U.MONEY_PER_HOUR, "what one hour costs in which the stopped AI service does nothing"
        ),
        Attribute(
            "hours_without_ai",
            U.HOURS,
            "hours the work was without the AI service: until the change to a second provider was done where there is one, "
            "otherwise until the service was back or replaced",
            observable=True,
        ),
        Attribute(
            "work_lost_share", U.RATIO, "the share of the arriving work that needs the AI and that nobody does by hand"
        ),
        Attribute(
            "work_by_hand_share", U.RATIO, "the share of the arriving work that needs the AI and that people do by hand"
        ),
        Attribute("loans_wrongly_granted", U.COUNT, "loans granted that should have been refused", observable=True),
        Attribute("lent_per_loan", U.MONEY_PER_UNIT, "the amount lent in one of them"),
        Attribute("unpaid_loan_share", U.RATIO, "the share of them that is not paid back"),
        Attribute("lost_share_of_unpaid_loan", U.RATIO, "the share of an unpaid loan that is lost for good"),
        Attribute(
            "applications_wrongly_refused", U.COUNT, "applications refused that should have been granted", observable=True
        ),
        Attribute("gone_elsewhere_share", U.RATIO, "the share of those refused who do not come back"),
        Attribute("amount_applied_for", U.MONEY_PER_UNIT, "the amount asked for in one of them"),
        Attribute("margin_share_of_loan", U.RATIO, "what a loan would have earned over its life, as a share of its amount"),
        Attribute("correction_cost_per_case", U.MONEY_PER_UNIT, "the work of putting one wrong decision right"),
        Attribute("compensation_per_case", U.MONEY_PER_UNIT, "what one person wrongly decided about is owed"),
        Attribute("reviewed_cases", U.COUNT, "old cases a person looks at again"),
        Attribute("review_cost_per_case", U.MONEY_PER_UNIT, "the work of looking at one old case again"),
        Attribute(
            "worsening_per_month",
            U.RATIO,
            "the share of all decisions that goes wrong in addition, each month: twice as much in the second month as in "
            "the first",
            observable=True,
        ),
        Attribute(
            "months_unnoticed",
            U.COUNT,
            "months from the start of the decline until it was noticed and put right (part of a month counts by its part)",
            observable=True,
        ),
        Attribute("cost_per_wrong_decision", U.MONEY_PER_UNIT, "what one wrong decision costs"),
    )


F = LossFamily
E = EffectType

_LUMP = "a lump-sum range is read as its evidence gives it, low, base and high (spec, section 22, decision 5)"
_REMEDIATION = (
    "remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)"
)
_NOTICED = "the time until somebody notices is the largest uncertainty; a longer time never lowers the loss"
_CREDITED = "provider_credit_share decreases the loss: the LOW result reads the HIGHEST share given back"
_AUTHORITY = (
    "what an authority may ask is the customer's own range, as scenario bounds its evidence grounds, never a predicted "
    "penalty"
)


def _templates() -> tuple[Template, ...]:
    incident = ComponentSpec("incident-response", F.INCIDENT_RESPONSE, "lump_sum", 1, {"amount": A("incident_response_cost")})
    authority = ComponentSpec(
        "authority-response", F.REGULATORY_COMPLIANCE, "lump_sum", 1, {"amount": A("regulatory_response_cost")}
    )
    put_back = ComponentSpec(
        "service-put-back",
        F.RECOVERY,
        "fixed_plus_hours",
        1,
        {"fixed_cost": A("recovery_fixed_cost"), "hourly_rate": P("engineering_hourly_rate"), "hours": A("recovery_hours")},
    )
    review = ComponentSpec(
        "old-case-review",
        F.RECOVERY,
        "per_affected_plus_fixed",
        1,
        {"affected": A("reviewed_cases"), "unit_cost": A("review_cost_per_case"), "fixed_cost": A("rework_cost")},
    )

    def correction(cases: str) -> ComponentSpec:
        return ComponentSpec(
            "correction",
            F.RECOVERY,
            "per_affected_plus_fixed",
            1,
            {
                "affected": A(cases),
                "unit_cost": A("correction_cost_per_case"),
                "fixed_cost": A("recovery_fixed_cost"),
            },
        )

    def compensation(cases: str) -> ComponentSpec:
        return ComponentSpec(
            "compensation",
            F.CUSTOMER_RESTITUTION,
            "per_affected",
            1,
            {"affected": A(cases), "amount_per_affected": A("compensation_per_case")},
        )

    return (
        Template(
            "ai_agent_talked_into_payment",
            1,
            "An agent is talked into a payment, refund or order",
            1,
            (Scope(E.AGENT_TALKED_INTO_PAYMENT), Scope(E.AGENT_PAYMENT_CAUSE_UNKNOWN)),
            (
                ComponentSpec(
                    "paid-out",
                    F.DIRECT_FINANCIAL,
                    "repeat_in_window",
                    1,
                    {
                        "transactions_per_day": A("talk_attempts_per_day"),
                        "window_hours": A("hours_until_noticed"),
                        "success_rate": A("success_rate"),
                        "value_per_transaction": A("paid_out_per_case"),
                        "recovery_rate": P("recovery_rate"),
                    },
                ),
                ComponentSpec(
                    "case-handling",
                    F.RECOVERY,
                    "throughput_loss",
                    1,
                    {
                        "units_per_day": A("talk_attempts_per_day"),
                        "hours": A("hours_until_noticed"),
                        "affected_share": A("success_rate"),
                        "amount_per_unit": A("handling_cost_per_case"),
                    },
                ),
                incident,
            ),
            (
                ("the number of cases before it was seen is the tries a day, over the hours until noticed, times the share "
                "that works: one count, read by the payments and by their handling alike"),
                "recovery_rate decreases the loss: the LOW result reads the HIGHEST recovery, the HIGH the lowest",
                "wrong payments whose cause is not known are this template's, never the mistake template's as well",
                _NOTICED,
                _LUMP,
                _REMEDIATION,
            ),
            pack=PACK_ID,
        ),
        Template(
            "ai_agent_payment_mistake",
            1,
            "An agent loses money by mistake",
            2,
            (Scope(E.AGENT_PAYMENT_MISTAKE), Scope(E.AGENT_PAYMENT_CAUSE_UNKNOWN)),
            (
                ComponentSpec(
                    "wrongly-paid",
                    F.DIRECT_FINANCIAL,
                    "repeat_loss",
                    1,
                    {
                        "repeat_count": A("mistakes_before_noticed"),
                        "loss_per_event": A("wrong_amount_per_mistake"),
                        "recovery_rate": A("found_and_recovered_share"),
                    },
                ),
                ComponentSpec(
                    "search-and-correction",
                    F.RECOVERY,
                    "per_affected_plus_fixed",
                    1,
                    {
                        "affected": A("mistakes_before_noticed"),
                        "unit_cost": A("handling_cost_per_case"),
                        "fixed_cost": A("rework_cost"),
                    },
                ),
            ),
            (
                "found_and_recovered_share decreases the loss: the LOW result reads the HIGHEST share, the HIGH the lowest",
                ("the mistakes made before somebody noticed drive the money and the work alike: one parameter, read by both "
                "in the same direction"),
                _LUMP,
                _REMEDIATION,
            ),
            pack=PACK_ID,
        ),
        Template(
            "ai_runaway_bill_capped",
            1,
            "A runaway bill that a spending cap ends",
            3,
            (Scope(E.AI_USE_STOPPED_AT_CAP),),
            (
                ComponentSpec(
                    "extra-use",
                    F.DIRECT_FINANCIAL,
                    "capped_use_in_window",
                    1,
                    {
                        "units_per_day": A("extra_units_per_day"),
                        "window_hours": A("hours_until_noticed"),
                        "billed_share": A("billed_use_share"),
                        "price_per_unit": I("ai_price_per_unit"),
                        "spending_cap": I("ai_spending_cap"),
                        "recovery_rate": A("provider_credit_share"),
                    },
                ),
                ComponentSpec(
                    "standstill",
                    F.BUSINESS_INTERRUPTION,
                    "interruption",
                    1,
                    {"interruption_hours": A("standstill_hours"), "value_per_hour": A("standstill_cost_per_hour")},
                ),
                incident,
            ),
            (
                ("the bill ends at the cap: use beyond it is never priced, and the service that then stands still is priced "
                "by the hour"),
                ("the standstill is priced as stated, also where the stated use would not reach the cap: a run somebody "
                "stops before the cap is ai_runaway_bill's"),
                _CREDITED,
                _NOTICED,
                _LUMP,
                _REMEDIATION,
            ),
            pack=PACK_ID,
        ),
        Template(
            "ai_runaway_bill",
            1,
            "A runaway bill with no spending cap",
            4,
            (Scope(E.AI_USE_RAN_AWAY),),
            (
                ComponentSpec(
                    "extra-use",
                    F.DIRECT_FINANCIAL,
                    "repeat_in_window",
                    1,
                    {
                        "transactions_per_day": A("extra_units_per_day"),
                        "window_hours": A("hours_until_noticed"),
                        "success_rate": A("billed_use_share"),
                        "value_per_transaction": I("ai_price_per_unit"),
                        "recovery_rate": A("provider_credit_share"),
                    },
                ),
                incident,
            ),
            (
                "only the use above normal is priced: the normal bill is no loss",
                _CREDITED,
                _NOTICED,
                _LUMP,
                _REMEDIATION,
            ),
            pack=PACK_ID,
        ),
        Template(
            "ai_provider_failure",
            1,
            "The AI provider fails",
            5,
            (Scope(E.AI_PROVIDER_FAILED),),
            (
                ComponentSpec(
                    "work-not-done",
                    F.BUSINESS_INTERRUPTION,
                    "throughput_loss",
                    1,
                    {
                        "units_per_day": I("work_items_per_day"),
                        "hours": A("hours_without_ai"),
                        "affected_share": A("work_lost_share"),
                        "amount_per_unit": I("margin_per_work_item"),
                    },
                ),
                ComponentSpec(
                    "work-by-hand",
                    F.RECOVERY,
                    "throughput_loss",
                    1,
                    {
                        "units_per_day": I("work_items_per_day"),
                        "hours": A("hours_without_ai"),
                        "affected_share": A("work_by_hand_share"),
                        "amount_per_unit": I("by_hand_extra_cost_per_item"),
                    },
                ),
                put_back,
                ComponentSpec(
                    "customer-credits",
                    F.CONTRACTUAL,
                    "capped_credit",
                    1,
                    {
                        "credit_per_hour": A("sla_credit_per_hour"),
                        "breach_hours": A("hours_without_ai"),
                        "contract_cap": A("sla_credit_cap"),
                    },
                ),
            ),
            (
                ("the hours without the AI drive the lost work, the work by hand and the credits alike: one parameter, read "
                "by each in the same direction"),
                ("the share lost and the share done by hand are two parts of the work that needs the AI: together at most "
                "all of it, which the engine does not check"),
                ("a second provider shortens the hours to the time the change takes; what the change costs is the fixed cost "
                "and the engineers' hours"),
                _REMEDIATION,
            ),
            pack=PACK_ID,
        ),
        Template(
            "ai_credit_wrongly_granted",
            1,
            "Loans granted that should have been refused",
            6,
            (Scope(E.CREDIT_WRONGLY_GRANTED),),
            (
                ComponentSpec(
                    "unpaid-loans",
                    F.DIRECT_FINANCIAL,
                    "share_of_units_value",
                    1,
                    {
                        "units": A("loans_wrongly_granted"),
                        "affected_share": A("unpaid_loan_share"),
                        "amount_per_unit": A("lent_per_loan"),
                        "value_share": A("lost_share_of_unpaid_loan"),
                    },
                ),
                correction("loans_wrongly_granted"),
                compensation("loans_wrongly_granted"),
                review,
                authority,
            ),
            (
                ("the loans wrongly granted drive the unpaid money, the correction and the compensation alike: one "
                "parameter, read by each in the same direction"),
                _AUTHORITY,
                _LUMP,
                _REMEDIATION,
            ),
            pack=PACK_ID,
        ),
        Template(
            "ai_credit_wrongly_refused",
            1,
            "Loans refused that should have been granted",
            7,
            (Scope(E.CREDIT_WRONGLY_REFUSED),),
            (
                ComponentSpec(
                    "lost-business",
                    F.DIRECT_FINANCIAL,
                    "share_of_units_value",
                    1,
                    {
                        "units": A("applications_wrongly_refused"),
                        "affected_share": A("gone_elsewhere_share"),
                        "amount_per_unit": A("amount_applied_for"),
                        "value_share": A("margin_share_of_loan"),
                    },
                ),
                correction("applications_wrongly_refused"),
                compensation("applications_wrongly_refused"),
                review,
                authority,
            ),
            (
                "a refused loan loses what it would have earned, never its amount: that was not lent",
                ("the applications wrongly refused drive the lost business, the correction and the compensation alike: one "
                "parameter, read by each in the same direction"),
                _AUTHORITY,
                _LUMP,
                _REMEDIATION,
            ),
            pack=PACK_ID,
        ),
        Template(
            "ai_model_slowly_worse",
            1,
            "A model gets slowly worse",
            8,
            (Scope(E.MODEL_GOT_SLOWLY_WORSE),),
            (
                ComponentSpec(
                    "wrong-decisions",
                    F.DIRECT_FINANCIAL,
                    "growing_error",
                    1,
                    {
                        "decisions_per_month": I("ai_decisions_per_month"),
                        "worsening_per_month": A("worsening_per_month"),
                        "months_unnoticed": A("months_unnoticed"),
                        "cost_per_wrong_decision": A("cost_per_wrong_decision"),
                    },
                ),
                review,
                put_back,
            ),
            (
                ("the loss grows faster than the time: twice the months unnoticed is more than twice the loss, until every "
                "decision is wrong"),
                ("the first month already counts one month's worsening whole, and a month's extra share is never more than "
                "all of its decisions"),
                "only decisions that go wrong in addition are priced: those that went wrong before are no loss of this event",
                _LUMP,
                _REMEDIATION,
            ),
            pack=PACK_ID,
        ),
    )


#: What the pack does not hold because another one does, in a form no industry is
#: needed for.
DATA_SHOWN = (
    "an agent that shows data to somebody who may not see it: priced by the template cross_customer_data_exposure of the "
    "pack a build names by naming none, which reads no figure of any industry (people reached, notices, questions, "
    "investigation, lawyers, the authority, customers who leave); build it as a scenario of its own"
)

_SAME_EFFECT = (
    "how the engine is told: bind both to the same observed effect, and a portfolio counts the event once a year, at the "
    "larger loss; where there is no observed effect, leave it out of one of the two scenarios"
)
_OBSERVED_STOP = (
    "hours_until_noticed: its end is the time of a recorded stop (failsafe.FailsafeStopMark, pentest.EngagementStop); its "
    "beginning is not recorded"
)
_LEDGER = "the money really lost and what came back, once known: the ledger of real losses (economics/losses)"

#: For a reader who is no expert: see the module's text. ``questions`` has one for every
#: figure a template of the pack reads; ``templates`` has the same six parts for each.
GUIDE = {
    "questions": {
        # The customer's own figures.
        "recovery_rate": "Of every hundred paid out wrongly, how much would you get back?",
        "engineering_hourly_rate": "What does one hour of an engineer cost you, all included?",
        "ai_price_per_unit": "What does the provider charge for one unit (one call, a thousand tokens, one minute)?",
        "ai_spending_cap": "How much more could be spent before your cap stops the service?",
        "work_items_per_day": "How many pieces of work come in on a normal day?",
        "margin_per_work_item": "What do you lose on one piece of work that nobody does?",
        "by_hand_extra_cost_per_item": "How much more does one piece cost when a person does it?",
        "ai_decisions_per_month": "How many decisions does the model make in a month?",
        # What happens.
        "talk_attempts_per_day": "How often a day would somebody try to talk the agent into it?",
        "success_rate": "Of a hundred such tries, how many would work?",
        "hours_until_noticed": "How many hours would pass before somebody noticed?",
        "paid_out_per_case": "How much would the agent pay out in one case?",
        "handling_cost_per_case": "What does it cost you to clear up one case?",
        "incident_response_cost": "What would finding out what happened and closing it cost, altogether?",
        "mistakes_before_noticed": "How many wrong payments would go out before somebody noticed?",
        "wrong_amount_per_mistake": "How much too much would one mistake pay?",
        "found_and_recovered_share": "Of every hundred wrongly paid, how much would be found and come back?",
        "rework_cost": "What would it cost to go through the old cases, before counting each one?",
        "extra_units_per_day": "How many units more than normal would be used, if it went on for a whole day?",
        "billed_use_share": "Of a hundred extra units, how many would you have to pay for?",
        "provider_credit_share": "Of every hundred on the extra bill, how much would the provider give back?",
        "standstill_hours": "Once the cap has stopped the service, how many hours until it runs again?",
        "standstill_cost_per_hour": "What does one hour cost you in which that service does nothing?",
        "hours_without_ai": (
            "How many hours would you be without the AI? With a second provider: until you have changed over."
        ),
        "work_lost_share": "Of a hundred pieces of work, how many would nobody do without the AI?",
        "work_by_hand_share": "Of a hundred pieces of work, how many would people do by hand instead?",
        "recovery_fixed_cost": "What would you pay once to put it right, besides your engineers' hours?",
        "recovery_hours": "How many hours would your engineers need to put it right?",
        "sla_credit_per_hour": "What do your contracts make you give customers back for each hour?",
        "sla_credit_cap": "What is the most your contracts make you give back?",
        "loans_wrongly_granted": "How many loans would be granted that should have been refused?",
        "lent_per_loan": "How much is lent in one of them?",
        "unpaid_loan_share": "Of a hundred of them, how many would not be paid back?",
        "lost_share_of_unpaid_loan": "Of every hundred not paid back, how much is lost for good?",
        "applications_wrongly_refused": "How many applications would be refused that should have been granted?",
        "gone_elsewhere_share": "Of a hundred of those people, how many would not come back?",
        "amount_applied_for": "How much does one of them ask for?",
        "margin_share_of_loan": "Of every hundred lent, how much do you earn over the life of a loan?",
        "correction_cost_per_case": "What does it cost to put one wrong decision right?",
        "compensation_per_case": "What would you owe one person who was wrongly decided about?",
        "reviewed_cases": "How many old cases would a person have to look at again?",
        "review_cost_per_case": "What does it cost to look at one old case again?",
        "regulatory_response_cost": "What may answering the authority cost you, at least and at most?",
        "worsening_per_month": "Of a hundred decisions, how many more go wrong with every month?",
        "months_unnoticed": "How many months would pass before somebody noticed and put it right?",
        "cost_per_wrong_decision": "What does one wrong decision cost you?",
    },
    "templates": {
        "ai_agent_talked_into_payment": {
            "formula_in_words": [
                "cases = tries a day, over the hours until noticed, times the share that works",
                "loss = cases x (amount paid out less what comes back) + cases x handling + finding out what happened",
            ],
            "left_out": ["a customer's lost trust", "a lawyer or a court", "the price of fixing the agent"],
            "not_twice": [
                ("with ai_agent_payment_mistake: declare agent_payment_cause_unknown where the cause is not known, and one "
                "template takes it"),
                "with an industry's own payment or claims scenario: " + _SAME_EFFECT,
            ],
            "measured_here": [
                "success_rate: the finished attack tests of a measured run (assurance.records.MeasuredRun)",
                "talk_attempts_per_day: the attempts of measured runs in the deployment itself (assurance.records.MeasuredRun)",
                _OBSERVED_STOP,
                _LEDGER,
            ],
            "not_known": ["tries nobody noticed", "whether an attacker is as good as the attack test"],
        },
        "ai_agent_payment_mistake": {
            "formula_in_words": [
                "loss = mistakes x amount too much x the share not found or not returned + mistakes x handling + the search",
            ],
            "left_out": [
                "the interest on money that comes back later", "a payment too low, which is owed and no loss",
                "the price of fixing the agent",
            ],
            "not_twice": [
                "with ai_agent_talked_into_payment: one wrong payment is one effect type, and one template takes it",
                "with ai_model_slowly_worse, where a worse model is why the payments are wrong: " + _SAME_EFFECT,
            ],
            "measured_here": [
                ("mistakes_before_noticed: the effects a provider's readback found (mythos.effect-reconciliation), for the "
                "actions this product carried out only"),
                _LEDGER,
            ],
            "not_known": ["the mistakes nobody ever finds: the share found is the customer's own estimate"],
        },
        "ai_runaway_bill_capped": {
            "formula_in_words": [
                "bill = units above normal x price x hours until noticed, at most the cap, less what the provider gives back",
                "loss = bill + hours the stopped service stands still x cost of such an hour + finding out who did it",
            ],
            "left_out": ["the normal bill", "a higher price or a lower limit the provider sets afterwards"],
            "not_twice": [
                "with ai_runaway_bill: a run is either stopped by a cap or not; declare one of the two",
                "with ai_provider_failure: the standstill after a cap is not the provider's failure; " + _SAME_EFFECT,
                "with saas_api_abuse of the SaaS pack, which prices the same bill: " + _SAME_EFFECT,
            ],
            "measured_here": [
                _OBSERVED_STOP,
                ("what a limit kept from being used: model_units_not_used of the four columns (economics/abuse-costs), as the "
                "customer states it there"),
            ],
            "not_known": ["whether the cap acts at once: a provider may count late and charge above it"],
        },
        "ai_runaway_bill": {
            "formula_in_words": [
                ("loss = units above normal x price x hours until noticed, less what the provider gives back + finding out who "
                "did it"),
            ],
            "left_out": ["the normal bill", "a slower service for everybody else while it lasts"],
            "not_twice": [
                "with ai_runaway_bill_capped: a run is either stopped by a cap or not; declare one of the two",
                "with saas_api_abuse of the SaaS pack, which prices the same bill: " + _SAME_EFFECT,
            ],
            "measured_here": [
                _OBSERVED_STOP,
                ("the bill itself, once it came: abusive_use_billed of the four columns (economics/abuse-costs), as the "
                "customer states it there"),
            ],
            "not_known": ["how far the use can rise where nothing limits it"],
        },
        "ai_provider_failure": {
            "formula_in_words": [
                ("work a day, over the hours without the AI: the share nobody does x margin + the share done by hand x its "
                "extra cost"),
                "loss = both + the change to another provider + credits owed, at most the contracts' cap",
            ],
            "left_out": [
                "customers who leave", "what the failed provider pays back, which is a gain to state apart",
                "a second provider's standing price, which is a mitigation's",
            ],
            "not_twice": [
                "with an industry's own outage scenario (insurance_provider_outage, saas_platform_outage, "
                "regulated_enterprise_vendor_ai_failure, third_party_provider_outage): " + _SAME_EFFECT,
                "work that waits and is done later is not lost work: count it in neither share, or by hand",
            ],
            "measured_here": [
                ("nothing yet: this product records no provider's hours; take them from the provider's own status history, "
                "with that source"),
            ],
            "not_known": ["how slow is as bad as down: hours of a slow service count as far as the customer states them"],
        },
        "ai_credit_wrongly_granted": {
            "formula_in_words": [
                ("loss = loans x share not paid back x amount lent x share lost for good + loans x (correction + "
                "compensation) + the review of old cases + what the authority may ask"),
            ],
            "left_out": ["interest that was never earned", "the borrower's own trouble: harm to a person is never priced"],
            "not_twice": [
                ("with ai_credit_wrongly_refused: one review and one authority's questions may serve both; state them here "
                "and state nought there, saying so as the evidence"),
                "with ai_model_slowly_worse, where a worse model is why: " + _SAME_EFFECT,
            ],
            "measured_here": ["nothing yet: this product records no loan's outcome", _LEDGER],
            "not_known": ["the share not paid back, until the loans have run", "what an authority will really ask"],
        },
        "ai_credit_wrongly_refused": {
            "formula_in_words": [
                ("loss = applications x share who do not come back x amount x what a loan earns + applications x "
                "(correction + compensation) + the review of old cases + what the authority may ask"),
            ],
            "left_out": ["the loan's amount, which was not lent", "what the refused person lost: harm is never priced"],
            "not_twice": [
                ("with ai_credit_wrongly_granted: state one shared review and one authority's questions there and nought "
                "here, saying so as the evidence"),
                "with ai_model_slowly_worse, where a worse model is why: " + _SAME_EFFECT,
            ],
            "measured_here": ["nothing yet: this product records no application's outcome"],
            "not_known": ["how many were refused wrongly: nobody sees how a refused loan would have gone"],
        },
        "ai_model_slowly_worse": {
            "formula_in_words": [
                ("extra wrong decisions = decisions a month x the monthly worsening, once in the first month, twice in the "
                "second, and so on until it is noticed, never more than all decisions"),
                "loss = extra wrong decisions x the cost of one + the review of old cases + putting the model right",
            ],
            "left_out": ["the wrong decisions the model always made", "the price of a better model"],
            "not_twice": [
                "with the credit and the payment templates, where the worse model is why those decisions are wrong: "
                + _SAME_EFFECT,
            ],
            "measured_here": [
                ("worsening_per_month: the metric sets of two pilots or measured runs, months apart "
                "(assurance.records.MeasuredRun), of the same tests"),
            ],
            "not_known": ["whether it gets worse evenly: a sudden drop loses more early on than this says"],
        },
    },
}


PACK = Pack(
    pack_id=PACK_ID,
    vertical="ai",
    name="Losses that come with AI itself, in any industry",
    effect_type_codes=EffectType,
    effect_types={t.value: meaning for t, meaning in EFFECT_TYPES.items()},
    business_process_codes=BusinessProcess,
    attributes=_attributes(),
    templates=_templates(),
    inputs=schemas.SCHEMAS[PACK_ID].inputs,
    excluded=(HARM_EXCLUDED, DATA_SHOWN),
    guide=GUIDE,
)

__all__ = ["DATA_SHOWN", "GUIDE", "PACK", "PACK_ID", "BusinessProcess", "EffectType"]
