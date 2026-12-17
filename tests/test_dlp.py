import unittest

from sentinel.dlp import (
    Classification,
    DlpAction,
    DlpRule,
    SharingChannel,
    evaluate_transfer,
    normalize_destination,
    normalize_resource_key,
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

    def test_policy_can_require_registered_destination(self) -> None:
        rule = DlpRule(
            "registered-only",
            Classification.INTERNAL,
            SharingChannel.CLOUD,
            DlpAction.ALLOW,
            approved_destination_required=True,
        )
        unregistered = evaluate_transfer(
            classification=Classification.INTERNAL,
            channel=SharingChannel.CLOUD,
            destination="Example Drive",
            rules=[rule],
        )
        registered = evaluate_transfer(
            classification=Classification.INTERNAL,
            channel=SharingChannel.CLOUD,
            destination="Example Drive",
            rules=[rule],
            approved_destinations=["example drive"],
        )
        self.assertEqual(unregistered.action, DlpAction.REQUIRE_APPROVAL)
        self.assertEqual(registered.action, DlpAction.ALLOW)

    def test_destination_normalization_is_case_insensitive_and_bounded(self) -> None:
        self.assertEqual(normalize_destination("  Partner@Example.org "), "partner@example.org")
        with self.assertRaises(ValueError):
            normalize_destination("\n")

    def test_resource_key_requires_a_scoped_absolute_drive_path(self) -> None:
        self.assertEqual(normalize_resource_key("C:\\Sensitive\\Report.docx"), "c:\\sensitive\\report.docx")
        for invalid in ("C:\\", "\\\\server\\share\\file.txt", "relative\\file.txt", "C:\\bad\nname.txt"):
            with self.subTest(path=invalid), self.assertRaises(ValueError):
                normalize_resource_key(invalid)


if __name__ == "__main__":
    unittest.main()
