import unittest

from sentinel.dlp import (
    Classification,
    DlpAction,
    DlpRule,
    SharingChannel,
    evaluate_transfer,
)


class DlpEvaluationTests(unittest.TestCase):
    def test_missing_policy_fails_closed_without_claiming_enforcement(self) -> None:
        result = evaluate_transfer(
            classification=Classification.CONFIDENTIAL,
            channel=SharingChannel.CLOUD,
            destination="unmanaged-cloud",
            rules=[],
        )
        self.assertEqual(result.action, DlpAction.DENY)
        self.assertIsNone(result.rule_id)
        self.assertEqual(result.enforcement_status, "not_enforced")

    def test_exact_destination_rule_wins_over_general_rule(self) -> None:
        rules = [
            DlpRule("general", Classification.CONFIDENTIAL, SharingChannel.EMAIL, DlpAction.REQUIRE_APPROVAL),
            DlpRule(
                "approved-recipient",
                Classification.CONFIDENTIAL,
                SharingChannel.EMAIL,
                DlpAction.ALLOW,
                destination="partner@example.org",
            ),
        ]
        decision = evaluate_transfer(
            classification=Classification.CONFIDENTIAL,
            channel=SharingChannel.EMAIL,
            destination="Partner@example.org",
            rules=rules,
        )
        self.assertEqual(decision.rule_id, "approved-recipient")
        self.assertEqual(decision.action, DlpAction.ALLOW)
        self.assertEqual(decision.enforcement_status, "not_enforced")

    def test_equal_priority_conflict_uses_most_restrictive_action(self) -> None:
        rules = [
            DlpRule("allow", Classification.INTERNAL, SharingChannel.USB, DlpAction.ALLOW),
            DlpRule("deny", Classification.INTERNAL, SharingChannel.USB, DlpAction.DENY),
        ]
        decision = evaluate_transfer(
            classification=Classification.INTERNAL,
            channel=SharingChannel.USB,
            destination="usb-device-42",
            rules=rules,
        )
        self.assertEqual(decision.rule_id, "deny")
        self.assertEqual(decision.action, DlpAction.DENY)


if __name__ == "__main__":
    unittest.main()
