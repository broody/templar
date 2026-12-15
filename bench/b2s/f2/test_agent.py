"""Local wallet checks for the F2 sandbox. No contract or prover required."""
import unittest
from dataclasses import replace
from unittest.mock import patch

from vectors import (
    GRANT, SECRET, VALID, Lot, Value, account, agent, channel, commitment, funding, output, payment,
    scenarios, source,
)
from reference.encoding import STARK_PRIME, digest_to_felts


def event(tx, position=5):
    """Reconstruct the AgentSettled payload in Cairo Serde order from the public call."""
    a = tx.calldata
    return agent.Settlement.decode(a[0], [
        int(tx.entrypoint == "recover_grant"), *a[6:8], *a[23:25], position, *a[2:4],
    ])


class AgentWallet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = source([funding(200, 1)], 0)
        cls.dst = payment(channel()[0], 60, 0)
        cls.padding = output(3, 64, Value(0)).encrypted
        cls.initial = GRANT.open_initial(SECRET, 100, GRANT.id)

    def prepare(self, **kwargs):
        params = dict(grant=GRANT, secret=SECRET, src=self.src, payment=self.dst,
                      change_delivery=self.padding, valid_until=VALID,
                      budget=None if kwargs.get("recovery") else self.initial)
        return agent.prepare(**(params | kwargs))

    def test_grant_scope_and_initial_opening(self):
        self.assertNotEqual(GRANT.receiver(SECRET), account(1).receiver)
        for name in ("chain", "pool", "token", "controller", "agent", "initial_budget", "expires"):
            other = replace(GRANT, **{name: getattr(GRANT, name) + 2})
            self.assertNotEqual(GRANT.id, other.id)
            self.assertNotEqual(GRANT.receiver(SECRET), other.receiver(SECRET))
            with self.assertRaises(ValueError):
                other.open_initial(SECRET, 100, GRANT.id)
        with self.assertRaises(ValueError):
            replace(GRANT, agent=GRANT.controller)
        with self.assertRaises(ValueError):
            self.prepare(secret=bytes([7]) * 32)
        for limit in (0, 99, 101, 2**128):
            with self.assertRaises(ValueError):
                GRANT.open_initial(SECRET, limit, GRANT.id)
        with self.assertRaises(ValueError):
            self.prepare(budget=replace(self.initial, remaining=101))

    def test_public_layout_and_modes(self):
        pay = self.prepare()
        reclaim = self.prepare(recovery=True)
        self.assertEqual(pay.entrypoint, "agent_pay")
        self.assertEqual(reclaim.entrypoint, "recover_grant")
        self.assertEqual(len(pay.calldata), 36)
        self.assertEqual(len(pay.proof_plan.private_words), 84)
        self.assertEqual(pay.proof_plan.private_words[6:8], (60, 100))
        self.assertTrue(set(GRANT.calldata + list(pay.calldata) + list(reclaim.calldata))
                        .isdisjoint({100, 60, 40, 140, 200, *digest_to_felts(SECRET)}))
        self.assertEqual(pay.calldata[2], agent.budget_commitment(SECRET, 40))
        self.assertEqual(reclaim.calldata[2], 0)
        self.assertNotEqual(pay.calldata[3], reclaim.calldata[3])
        self.assertNotEqual(pay.proof_plan.binding, reclaim.proof_plan.binding)
        self.assertEqual(pay.proof_plan.nullifiers, reclaim.proof_plan.nullifiers)
        self.assertEqual(pay.proof_plan.commitments, reclaim.proof_plan.commitments)
        self.assertEqual(self.initial.advance(GRANT, SECRET, event(reclaim)), self.initial)
        with self.assertRaises(ValueError):
            self.prepare(recovery=True, budget=self.initial)

    def test_check_funding_before_signing(self):
        plan = scenarios()[1]["fund"][0]
        a, b, change = funding(200, 1), funding(150, 2), output(1, 3, Value(0))
        outputs = (a, b, change)
        self.assertEqual(GRANT.check_funding(SECRET, plan, outputs, 350), (0, 1))
        labelled = replace(b, value=Value(150, (Lot(1, 0, 10),)))
        unsafe = (a, labelled, change)
        matching = replace(plan, commitments=tuple(map(commitment, unsafe)))
        with self.assertRaisesRegex(ValueError, "unlabelled"):
            GRANT.check_funding(SECRET, matching, unsafe, 350)
        for actual, dst, amount in ((plan, outputs, 349), (plan, outputs, 0),
                                    (matching, outputs, 350), (plan, (b, a, change), 350),
                                    (plan, outputs[:2], 350), (self.prepare().proof_plan, outputs, 350)):
            with self.assertRaises(ValueError):
                GRANT.check_funding(SECRET, actual, dst, amount)

    def test_confirmed_receipts_in_order_without_input_openings(self):
        first = event(self.prepare())
        current = self.initial.advance(GRANT, SECRET, first)
        other = source([funding(150, 2)], 0)
        second = event(self.prepare(src=other, payment=payment(channel()[0], 40, 2),
                                    budget=current), 7)
        self.assertEqual(current.remaining, 40)
        exhausted = current.advance(GRANT, SECRET, second)
        self.assertEqual(exhausted.remaining, 0)
        self.assertEqual(exhausted.commitment, agent.budget_commitment(SECRET, 0))
        self.assertNotEqual(exhausted.commitment, 0)
        with self.assertRaises(ValueError):
            self.prepare(budget=exhausted)
        for state, bad in ((self.initial, second), (current, first), (current, replace(
                second, next_budget=GRANT.initial_budget))):
            with self.assertRaises(ValueError):
                state.advance(GRANT, SECRET, bad)

    def test_change_without_agent_delivery(self):
        e = event(self.prepare())
        value, _ = agent.recover_change(GRANT, SECRET, self.src, e)
        self.assertEqual(value, Value(140))
        self.assertEqual(e.change_position, 5)
        for bad in (replace(e, receipt=(e.receipt + 1) % STARK_PRIME),
                    replace(e, grant_id=GRANT.id + 1), replace(e, nf=bytes([5]) * 32),
                    replace(e, change=bytes([6]) * 32)):
            with self.assertRaises(ValueError):
                agent.recover_change(GRANT, SECRET, self.src, bad)
            with self.assertRaises(ValueError):
                self.initial.advance(GRANT, SECRET, bad)
        for src in (replace(self.src, position=1), replace(self.src, rho=bytes([3]) * 32)):
            with self.assertRaises(ValueError):
                agent.recover_change(GRANT, SECRET, src, e)

    def test_receipt_wrap_and_ranges(self):
        e = event(self.prepare())
        for pad in (0, STARK_PRIME - 60, STARK_PRIME - 1):
            with patch.object(agent, "_mask", return_value=pad):
                wrapped = event(self.prepare())
                self.assertEqual(wrapped.receipt, (pad + 60) % STARK_PRIME)
                self.assertEqual(wrapped.debit(GRANT, SECRET), 60)
        with self.assertRaises(ValueError):
            replace(e, receipt=STARK_PRIME)
        for debit in (0, 2**128, STARK_PRIME - 1):
            bad = replace(e, receipt=(e.receipt - 60 + debit) % STARK_PRIME)
            with self.assertRaises(ValueError):
                bad.debit(GRANT, SECRET)
        for data in ([2] * 8, [0] * 7, [0] * 9):
            with self.assertRaises(ValueError):
                agent.Settlement.decode(GRANT.id, data)

    def test_alternative_payment_on_same_input_has_distinct_mask(self):
        first = event(self.prepare())
        second = event(self.prepare(payment=payment(channel()[0], 41, 1)))
        self.assertEqual(first.nf, second.nf)
        self.assertNotEqual(first.change, second.change)
        self.assertNotEqual((first.receipt - 60) % STARK_PRIME, (second.receipt - 41) % STARK_PRIME)

    def test_no_lots_or_unfunded_debit(self):
        labelled = Value(60, (Lot(1, 0, 10),))
        with self.assertRaises(ValueError):
            self.prepare(src=replace(self.src, value=labelled))
        with self.assertRaises(ValueError):
            self.prepare(src=replace(self.src, siblings=self.src.siblings[:-1]))
        for value in (labelled, Value(0), Value(101), Value(201)):
            with self.assertRaises(ValueError):
                self.prepare(payment=replace(self.dst, value=value))
        with self.assertRaises(ValueError):
            self.prepare(payment=replace(self.dst, receiver=GRANT.receiver(SECRET)))
        final = self.prepare(payment=output(1, 88, Value(200)), recovery=True)
        value, _ = agent.recover_change(GRANT, SECRET, self.src, event(final))
        self.assertEqual(value, Value(0))


if __name__ == "__main__":
    unittest.main()
