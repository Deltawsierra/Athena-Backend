"""The plain words of the guided questions (:mod:`.guided`): for every figure a ready scenario
reads, a question, a made-up example and who could know (``docs/economics/spec-v1.md``, section 54).

An example shows the form of an answer. It is never proposed, and no answer is filled in from
it. A share is asked as "of a hundred", so nobody has to think in fractions. The AI loss pack
asks its own questions (:data:`.pack_ai.GUIDE`): they are read from there and not said twice.

:data:`STARTS` holds the few starting values that need no study: the whole width of what is
possible, or the hours of a week in which somebody looks on working days. For money, for a
number of customers and for how often something happens there is none, and the question says so.

Pure: words and nothing else.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from .pack_ai import GUIDE

BOOKS = "whoever keeps the books"
OPS = "whoever runs the system day to day"
ENG = "the engineers who would repair it"
SEC = "whoever answers security incidents"
LEGAL = "your lawyer, or whoever signs the contracts"
HELP = "whoever leads customer support"
BUYER = "whoever pays the provider's invoice"
SALES = "whoever looks after the customers"
STAFF = "whoever plans the staff"

#: name: (question, example, who could know). ``None`` for a question the AI loss pack asks.
_WORDS = {
    # how often
    "frequency": ("How many times in a year would this happen?", "0.2 to 2, most likely 0.5 (once in two years)", SEC),
    # the parameter set's own figures
    "average_transaction_value": ("How much money moves in one ordinary payment?", "80 to 150, most likely 110", BOOKS),
    "engineering_hourly_rate": (None, "70 to 130, most likely 95", STAFF),
    "external_counsel_hourly_rate": ("What does one hour of an outside lawyer cost?", "250 to 600, most likely 400", LEGAL),
    "legal_retainer": ("What do you pay an outside lawyer to begin, before the first hour?", "0 to 20000, most likely 5000", LEGAL),
    "margin_per_hour": ("What do you earn in one hour of this service, after its costs?", "200 to 900, most likely 500", BOOKS),
    "notification_fixed_cost": ("What does it cost to prepare a letter to everybody concerned, before sending the first?", "2000 to 15000, most likely 6000", LEGAL),
    "notification_unit_cost": ("What does it cost to inform one person?", "0.5 to 3, most likely 1", LEGAL),
    "recovery_rate": (None, "20 to 80 of a hundred, most likely 50", BOOKS),
    "security_responder_hourly_rate": ("What does one hour of a person who works on an incident cost, all included?", "80 to 200, most likely 120", SEC),
    "support_agent_hourly_rate": ("What does one hour of a person in customer support cost, all included?", "25 to 50, most likely 35", STAFF),
    "transactions_per_day": ("How many payments go through on a normal day?", "800 to 1500, most likely 1100", OPS),
    "vendor_exit_cost": ("What would it cost to leave one important supplier and move to another?", "20000 to 200000, most likely 60000", BUYER),
    # what an effect states, banking and shared
    "affected_customers": ("How many customers would it reach?", "50 to 2000, most likely 300", OPS),
    "churn_rate": ("Of a hundred customers it reached, how many more than usual left? Only a figure from your own records counts here.", "2 of a hundred, from last year's list of cancellations", SALES),
    "churn_recovery_years": ("How many years until you have won back what you earned on them?", "0.5 to 3, most likely 1", SALES),
    "contact_rate": ("Of a hundred customers it reached, how many would contact support?", "10 to 60, most likely 30", HELP),
    "counsel_hours": ("How many hours would an outside lawyer work on it?", "10 to 120, most likely 40", LEGAL),
    "exploitable_window_hours": ("How many hours would it stay possible before somebody noticed?", "2 to 72, most likely 16", SEC),
    "forensics_fixed_cost": ("What do outside investigators cost to begin with?", "5000 to 40000, most likely 15000", SEC),
    "handling_hours": ("How many hours does one contact with support take?", "0.1 to 0.8, most likely 0.3", HELP),
    "incident_response_cost": (None, "2000 to 20000, most likely 6000", SEC),
    "investigation_hours": ("How many hours would your people spend finding out what happened?", "10 to 200, most likely 60", SEC),
    "legal_response_cost": ("What would lawyers and answers to the authority cost, altogether?", "5000 to 80000, most likely 20000", LEGAL),
    "loss_per_event": ("How much would be lost each time it happens?", "50 to 900, most likely 200", BOOKS),
    "loss_per_missed_case": ("How much is lost in one case that nobody caught?", "200 to 3000, most likely 900", BOOKS),
    "margin_per_customer_per_year": ("What do you earn on one customer in a year, after costs?", "40 to 200, most likely 90", BOOKS),
    "market_capitalisation": ("What is the whole company worth on the stock market? If it is not listed, answer that you do not know.", "900000000, from the exchange's page of that day", BOOKS),
    "missed_cases": ("How many cases would slip through that should have been caught?", "5 to 200, most likely 40", OPS),
    "outage_hours": ("How many hours would the provider be gone?", "1 to 24, most likely 4", OPS),
    "recovery_fixed_cost": (None, "1000 to 15000, most likely 4000", ENG),
    "recovery_hours": (None, "8 to 80, most likely 24", ENG),
    "regulatory_response_cost": (None, "0 to 200000, most likely 30000", LEGAL),
    "repeat_count": ("How many times would it happen before somebody stopped it?", "2 to 60, most likely 10", OPS),
    "restitution_per_customer": ("What would you owe each customer it reached?", "0 to 300, most likely 40", LEGAL),
    "rework_cost": (None, "1000 to 9000, most likely 3000", OPS),
    "share_price_decline": ("Of every hundred of the share price, how much would be lost because of it? If the company is not listed, answer that you do not know.", "0 to 6, most likely 1", BOOKS),
    "sla_credit_cap": (None, "5000 to 20000, most likely 10000", LEGAL),
    "sla_credit_per_hour": (None, "100 to 800, most likely 300", LEGAL),
    "success_rate": (None, "2 to 15 of a hundred, most likely 5", "whoever tested the system"),
    # the AI loss pack
    "ai_decisions_per_month": (None, "8000 to 12000, most likely 10000", OPS),
    "ai_price_per_unit": (None, "0.01, from the provider's price list", BUYER),
    "ai_spending_cap": (None, "20000, from the provider's billing page", BUYER),
    "by_hand_extra_cost_per_item": (None, "3 to 9, most likely 5", STAFF),
    "margin_per_work_item": (None, "4 to 10, most likely 6", BOOKS),
    "work_items_per_day": (None, "900 to 1500, most likely 1200", OPS),
    "amount_applied_for": (None, "5000 to 15000, most likely 9000", BOOKS),
    "applications_wrongly_refused": (None, "20 to 300, most likely 80", OPS),
    "billed_use_share": (None, "90 to 100 of a hundred, most likely 100", BUYER),
    "compensation_per_case": (None, "0 to 400, most likely 100", LEGAL),
    "correction_cost_per_case": (None, "20 to 120, most likely 50", OPS),
    "cost_per_wrong_decision": (None, "30 to 80, most likely 50", BOOKS),
    "extra_units_per_day": (None, "200000 to 6000000, most likely 1000000", OPS),
    "found_and_recovered_share": (None, "40 to 80 of a hundred, most likely 60", BOOKS),
    "gone_elsewhere_share": (None, "50 to 90 of a hundred, most likely 70", SALES),
    "handling_cost_per_case": (None, "15 to 60, most likely 30", HELP),
    "hours_until_noticed": (None, "2 to 60, most likely 14", OPS),
    "hours_without_ai": (None, "2 to 30, most likely 8", OPS),
    "lent_per_loan": (None, "5000 to 15000, most likely 9000", BOOKS),
    "loans_wrongly_granted": (None, "10 to 120, most likely 40", OPS),
    "lost_share_of_unpaid_loan": (None, "40 to 80 of a hundred, most likely 60", BOOKS),
    "margin_share_of_loan": (None, "5 to 12 of a hundred, most likely 8", BOOKS),
    "mistakes_before_noticed": (None, "3 to 60, most likely 12", OPS),
    "months_unnoticed": (None, "2 to 12, most likely 5", OPS),
    "paid_out_per_case": (None, "80 to 400, most likely 150", BOOKS),
    "provider_credit_share": (None, "0 to 25 of a hundred, most likely 0", BUYER),
    "review_cost_per_case": (None, "5 to 25, most likely 12", STAFF),
    "reviewed_cases": (None, "200 to 3000, most likely 800", OPS),
    "standstill_cost_per_hour": (None, "500 to 2000, most likely 1000", BOOKS),
    "standstill_hours": (None, "1 to 8, most likely 3", OPS),
    "talk_attempts_per_day": (None, "1 to 40, most likely 6", SEC),
    "unpaid_loan_share": (None, "10 to 35 of a hundred, most likely 20", BOOKS),
    "work_by_hand_share": (None, "20 to 50 of a hundred, most likely 40", STAFF),
    "work_lost_share": (None, "10 to 40 of a hundred, most likely 20", OPS),
    "worsening_per_month": (None, "0.2 to 1 of a hundred, most likely 0.5", OPS),
    "wrong_amount_per_mistake": (None, "50 to 900, most likely 200", BOOKS),
    # insurance
    "average_annual_premium": ("What does one policy bring in a year?", "400 to 900, most likely 600", BOOKS),
    "claims_per_day": ("How many claims are decided on a normal day?", "100 to 300, most likely 180", OPS),
    "loss_ratio": ("Of every hundred of premium, how much goes out again as claims?", "55 to 75, most likely 65", BOOKS),
    "manual_claim_handling_cost": ("What does it cost when a person handles one claim?", "20 to 60, most likely 35", STAFF),
    "policy_count": ("How many policies are in force?", "48000, from the policy system", BOOKS),
    "regulatory_jurisdiction_count": ("In how many places would a regulator have to be answered?", "1 to 4, most likely 2", LEGAL),
    "excess_claims_share": ("Of every hundred of claims you expect, how much more would the wrongly accepted policies cost?", "10 to 60, most likely 30", BOOKS),
    "exposed_policy_share": ("Of a hundred policies, how many would have their people's data shown?", "1 to 20, most likely 5", OPS),
    "interest_and_penalty_per_claim": ("What interest and penalties would you owe on one claim that was wrongly refused?", "20 to 200, most likely 70", LEGAL),
    "manual_handling_share": ("Of a hundred claims that come in meanwhile, how many would people handle by hand?", "30 to 90, most likely 60", STAFF),
    "margin_per_policy_per_year": ("What do you earn on one policy in a year, after costs?", "20 to 90, most likely 50", BOOKS),
    "mispriced_policy_share": ("Of a hundred policies, how many would have a wrong price?", "1 to 15, most likely 4", OPS),
    "overpaid_claim_rate": ("Of a hundred claims decided meanwhile, how many would be paid too high?", "1 to 10, most likely 3", OPS),
    "overpayment_per_claim": ("How much too much would be paid on one such claim?", "100 to 2000, most likely 500", BOOKS),
    "premium_shortfall_share": ("Of every hundred of the right premium, how much would not be charged?", "5 to 30, most likely 12", BOOKS),
    "regulatory_response_per_regulator": ("What does answering one regulator cost, at least and at most?", "5000 to 90000, most likely 20000", LEGAL),
    "wrongly_accepted_policy_share": ("Of a hundred policies, how many would be accepted against your own rules?", "0.5 to 8, most likely 2", OPS),
    "wrongly_denied_claims": ("How many claims would be refused that should have been paid?", "10 to 300, most likely 60", OPS),
    # healthcare
    "batch_value": ("What is one production batch worth?", "50000 to 300000, most likely 120000", BOOKS),
    "breach_cost_per_record": ("What does the answer to a data leak cost for one record?", "5 to 60, most likely 20", LEGAL),
    "care_disruption_cost_per_hour": ("What does one hour of disturbed daily work cost you in money, as overtime or moved appointments?", "500 to 4000, most likely 1500", OPS),
    "patient_record_count": ("How many patient records do you hold?", "120000, from the records system", OPS),
    "research_asset_value": ("What is the research at risk worth to you?", "200000 to 5000000, most likely 1000000", BOOKS),
    "affected_batches": ("How many production batches would it concern?", "1 to 8, most likely 2", OPS),
    "altered_record_share": ("Of a hundred records you hold, how many would be read or changed without permission?", "0.1 to 5, most likely 1", OPS),
    "clinical_review_cost": ("What would it cost to check again the decisions made meanwhile?", "2000 to 30000, most likely 9000", OPS),
    "compromised_share": ("Of every hundred of that research's worth, how much would be lost?", "5 to 60, most likely 20", BOOKS),
    "correction_cost_per_record": ("What does it cost to check and correct one record?", "2 to 20, most likely 8", STAFF),
    "disruption_hours": ("How many hours would the daily work be disturbed?", "2 to 48, most likely 10", OPS),
    "exposed_record_share": ("Of a hundred records you hold, how many would be shown to somebody who may not see them?", "0.1 to 10, most likely 1", OPS),
    "quarantine_fixed_cost": ("What does it cost to set the batches concerned apart and decide on them?", "3000 to 40000, most likely 12000", OPS),
    # software as a service
    "abuse_spend_cap_per_hour": ("What is the most your cloud and AI bill could rise in one hour? Where a cap exists, the cap.", "50 to 3000, most likely 400", BUYER),
    "contract_sla_credit_cap": ("What is the most your contracts make you give back for an outage?", "5000 to 60000, most likely 20000", LEGAL),
    "contract_sla_credit_per_hour": ("What do your contracts make you give back for each hour of an outage, all customers together?", "100 to 2000, most likely 600", LEGAL),
    "recurring_margin_per_tenant": ("What do you earn on one customer company in a year, after costs?", "2000 to 12000, most likely 5000", BOOKS),
    "tenant_count": ("How many customer companies use the platform?", "240, from the billing system", BOOKS),
    "usage_margin_per_hour": ("Only if you bill by use: what do you earn on that use in one hour, after costs?", "30 to 300, most likely 100", BOOKS),
    "abuse_hours": ("How many hours would the misuse last before it was stopped?", "2 to 72, most likely 16", OPS),
    "abuse_load_share": ("Of every hundred of that highest rise, how much would the misuse really use?", "20 to 100, most likely 60", OPS),
    "affected_people": ("How many people's data would it reach?", "100 to 20000, most likely 1500", OPS),
    "affected_tenant_share": ("Of a hundred customer companies, how many would it reach?", "1 to 30, most likely 5", OPS),
    "breach_credit_per_tenant": ("What would you owe one customer company it reached?", "0 to 8000, most likely 1500", LEGAL),
    "notification_cost_per_tenant": ("What does it cost to inform one customer company and answer its questions?", "50 to 900, most likely 250", SALES),
    # regulated enterprise
    "contract_count": ("How many contracts promise something about this data or service?", "65, from the contract list", LEGAL),
    "control_obligation_count": ("How many rules and promises does this work have to keep?", "20 to 90, most likely 45", LEGAL),
    "process_margin_per_hour": ("What do you earn in one hour of this work, after its costs?", "200 to 2000, most likely 700", BOOKS),
    "affected_contract_share": ("Of a hundred of those contracts, how many would be broken?", "1 to 30, most likely 8", LEGAL),
    "affected_obligation_share": ("Of a hundred of those rules and promises, how many would be broken?", "1 to 20, most likely 5", LEGAL),
    "compliance_response_per_obligation": ("What does it cost to put one of them right again?", "500 to 9000, most likely 2500", LEGAL),
    "interruption_hours": ("How many hours would the work stand still or be slow?", "2 to 72, most likely 12", OPS),
    "response_cost_per_contract": ("What does it cost to answer the other side of one broken contract?", "500 to 9000, most likely 2000", LEGAL),
    "vendors_to_replace": ("How many important suppliers would you have to replace?", "0 to 2, most likely 1", BUYER),
    # government
    "mission_cost_per_hour": ("What does one hour without this service cost you?", "300 to 5000, most likely 1200", OPS),
    "oversight_body_count": ("How many bodies would you have to report it to?", "1 to 5, most likely 2", LEGAL),
    "response_team_hourly_rate": ("What does one hour of your own response team cost, all included?", "50 to 140, most likely 85", STAFF),
    "affected_components": ("How many parts or suppliers would you have to replace?", "1 to 12, most likely 3", ENG),
    "replacement_cost_per_component": ("What does it cost to replace one and approve it again?", "3000 to 60000, most likely 15000", ENG),
    "reporting_cost_per_body": ("What does it cost to report to one body and answer it?", "1000 to 20000, most likely 5000", LEGAL),
    # manufacturing
    "downtime_cost_per_hour": ("What does one hour in which the plant stands still cost, besides what you do not sell?", "500 to 6000, most likely 2000", OPS),
    "equipment_count": ("How many machines, robots and controllers do you have?", "85, from the list of machines", OPS),
    "equipment_value": ("What would one new machine cost?", "20000 to 250000, most likely 80000", BOOKS),
    "margin_per_unit": ("What do you earn on one piece, after its costs?", "2 to 9, most likely 5", BOOKS),
    "safety_response_cost": ("What does one shutdown with inspection and new approval cost?", "10000 to 150000, most likely 40000", OPS),
    "units_per_day": ("How many pieces do you make on a normal day?", "3000 to 5000, most likely 4000", OPS),
    "affected_line_share": ("Of every hundred of your production, how much would stop?", "10 to 100, most likely 40", OPS),
    "contract_penalty_cost": ("What would you owe your customers for delivering late?", "0 to 90000, most likely 15000", LEGAL),
    "damage_ratio": ("Of every hundred of one item's worth, how much would the damage take?", "10 to 100, most likely 35", ENG),
    "damaged_equipment_share": ("Of a hundred machines, how many would be damaged?", "1 to 15, most likely 3", ENG),
    "expedite_cost": ("What would it cost to get supplies in a hurry from elsewhere?", "2000 to 50000, most likely 12000", BUYER),
    "shutdown_hours": ("How many hours would production stand still until it is approved again?", "8 to 120, most likely 36", OPS),
    # mobility
    "contribution_margin_per_trip": ("What do you earn on one trip, after its costs?", "2 to 12, most likely 5", BOOKS),
    "fleet_size": ("How many vehicles do you have?", "320, from the list of vehicles", OPS),
    "recall_cost_per_vehicle": ("What does it cost to call back one vehicle, check it and return it?", "200 to 2500, most likely 700", OPS),
    "trips_per_day": ("How many trips do your vehicles make on a normal day?", "2000 to 4000, most likely 2800", OPS),
    "vehicle_asset_cost": ("What would one new vehicle cost?", "30000 to 90000, most likely 50000", BOOKS),
    "affected_fleet_share": ("Of a hundred vehicles, how many would stand still?", "5 to 80, most likely 25", OPS),
    "compensation_per_trip": ("What would you give a rider back for one disturbed trip?", "2 to 40, most likely 12", LEGAL),
    "damaged_fleet_share": ("Of a hundred vehicles, how many would be damaged?", "0.5 to 10, most likely 2", ENG),
    "disrupted_trip_share": ("Of a hundred trips in those hours, how many would be late, sent elsewhere or cancelled?", "10 to 90, most likely 40", OPS),
    "field_recovery_cost_per_vehicle": ("What does it cost to fetch or restart one vehicle on the road?", "60 to 600, most likely 200", OPS),
    "operations_response_cost": ("What would the control room's work and the search for the cause cost, altogether?", "2000 to 40000, most likely 10000", OPS),
    "recall_share": ("Of a hundred vehicles, how many would have to be called back?", "1 to 60, most likely 15", ENG),
}  # fmt: skip

WORDS: Mapping[str, tuple[str, str, str]] = MappingProxyType(
    {
        name: (question or GUIDE["questions"][name], example, who)
        for name, (question, example, who) in _WORDS.items()
    }
)

_WHOLE = (
    "0",
    "50",
    "100",
    "the whole width of what is possible: nought to a hundred of a hundred, with the middle as likeliest",
)
_NOTHING_BACK = (
    "0",
    "0",
    "100",
    "nothing comes back is taken as likeliest, and everything between nought and all of it as possible",
)
_WEEK = (
    "1",
    "16",
    "64",
    ("somebody looks on working days: one hour at best, one night at 16 hours, a weekend from Friday "
    "evening to Monday morning at 64"),
)
#: name: (low, likeliest, high, what it rests on), in the unit the question is answered in.
STARTS: Mapping[str, tuple[str, str, str, str]] = MappingProxyType(
    {
        "success_rate": _WHOLE,
        "contact_rate": _WHOLE,
        "abuse_load_share": _WHOLE,
        "billed_use_share": (
            "100",
            "100",
            "100",
            "every extra unit is taken as charged",
        ),
        "recovery_rate": _NOTHING_BACK,
        "found_and_recovered_share": _NOTHING_BACK,
        "provider_credit_share": _NOTHING_BACK,
        "hours_until_noticed": _WEEK,
        "exploitable_window_hours": _WEEK,
        "abuse_hours": _WEEK,
    }
)

__all__ = ["STARTS", "WORDS"]
