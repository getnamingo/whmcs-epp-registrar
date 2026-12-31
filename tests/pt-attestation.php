<?php
// Run from the repository: php tests/pt-attestation.php
if (PHP_SAPI !== 'cli') {
    exit(1);
}
define('WHMCS', true);
require __DIR__ . '/../epp.php';
$attest = 'epp_ptAttestation';

$contact = [
    'type' => 'int', 'firstname' => 'Example', 'lastname' => 'Person',
    'companyname' => '', 'address1' => 'Example Street 1', 'city' => 'Lisbon',
    'postcode' => '1000-001', 'country' => 'PT',
    'fullphonenumber' => '+351.912345678', 'email' => 'person@example.test',
    'vat' => 'PT123456789',
];
function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}
function rejected(callable $run): string
{
    try {
        $run();
    } catch (RuntimeException $e) {
        return $e->getMessage();
    }
    throw new RuntimeException('Expected verification to be rejected');
}

$error = rejected(fn () => $attest($contact, []));
check(preg_match('/pt_full_verified:YYYY-MM-DD:([a-f0-9]{64})/', $error, $match) === 1,
    'Missing approval should provide the method fingerprint');
$hash = $match[1];
$today = new DateTimeImmutable('today', new DateTimeZone('UTC'));
$method = fn (string $date) => "pt_full_verified:$date:$hash";
$approved = ['is_validated' => 1, 'validation_method' => $method($today->format('Y-m-d'))];
$result = $attest($contact, $approved);
check($result === ['validated' => 'true', 'validatedDate' => $today->format('Y-m-d\TH:i:s\Z')],
    'Valid approval should transmit the recorded date');
foreach (['email', 'admin_manual', 'pt_full_verified', $method('2025-02-30'),
    $method($today->modify('+1 day')->format('Y-m-d')),
    $method($today->modify('-4 years')->format('Y-m-d'))] as $invalid) {
    rejected(fn () => $attest($contact, [
        'is_validated' => 1, 'validation_method' => $invalid,
        'validation_checked_at' => $today->format('Y-m-d H:i:s'),
    ]));
}
rejected(fn () => $attest($contact, array_replace($approved, ['is_validated' => 0])));
foreach (['firstname', 'address1', 'email', 'fullphonenumber', 'vat', 'companyname'] as $field) {
    $changed = $contact;
    $changed[$field] .= '1';
    rejected(fn () => $attest($changed, $approved));
}
// WHMCS stores a single validation row for all role payloads sharing the
// selected contact identity. Verify that recorded manual approvals coexist.
$technical = array_replace($contact, ['firstname' => 'Technical', 'fullphonenumber' => '+351.912345679']);
$error = rejected(fn () => $attest($technical, $approved));
check(preg_match('/pt_full_verified:YYYY-MM-DD:([a-f0-9]{64})/', $error, $match) === 1,
    'Distinct payload must have its own fingerprint');
$techMethod = 'pt_full_verified:' . $today->format('Y-m-d') . ':' . $match[1];
$registrantMethod = $method($today->modify('-1 day')->format('Y-m-d'));
$line = fn (string $action, string $value, string $note = '') =>
    '[2026-01-01 10:00:00] ' . $action . ' by Operator (#1) using method: ' . $value
    . ($note === '' ? '' : ' | Note: ' . $note);
$history = [
    'is_validated' => 1,
    'validation_method' => $techMethod,
    'validation_log' => $line('Validated manually', $registrantMethod, 'Evidence A') . "\n"
        . $line('Validated manually', $techMethod, 'Evidence B'),
];
check($attest($contact, $history)['validatedDate'] === $today->modify('-1 day')->format('Y-m-d\TH:i:s\Z'),
    'Earlier registrant approval survives a later approval for a different payload');
check($attest($technical, $history)['validatedDate'] === $today->format('Y-m-d\TH:i:s\Z'),
    'Latest technical approval remains valid');
rejected(fn () => $attest($contact, array_replace($history, ['is_validated' => 0])));
rejected(fn () => $attest($contact, array_replace($history, ['validation_method' => 'email'])));

// A fresh PT approval after revocation or ordinary verification must not
// resurrect an earlier role approval.
foreach ([$line('Marked as unvalidated', 'admin_manual'),
    $line('Generated validation token', 'token_generated'),
    $line('Validated manually', 'admin_manual'),
    'Validated by email token on 2026-01-01T10:00:00+00:00'] as $boundary) {
    $reset = array_replace($history, ['validation_log' => $line('Validated manually', $registrantMethod)
        . "\n" . $boundary . "\n" . $line('Validated manually', $techMethod)]);
    rejected(fn () => $attest($contact, $reset));
    check($attest($technical, $reset)['validated'] === 'true', 'New approval after reset remains usable');
}
$noteOnly = array_replace($history, ['validation_log' => $line('Added admin note', $techMethod,
    $line('Validated manually', $registrantMethod)) . "\n" . $line('Validated manually', $techMethod)]);
rejected(fn () => $attest($contact, $noteOnly));
$latestExpired = array_replace($history, ['validation_log' => $line('Validated manually', $registrantMethod) . "\n"
    . $line('Validated manually', $method($today->modify('-4 years')->format('Y-m-d'))) . "\n"
    . $line('Validated manually', $techMethod)]);
rejected(fn () => $attest($contact, $latestExpired));

// Unrelated historical approvals cannot be revived by directly replacing the
// current method without its corresponding manual audit event.
$unlogged = array_replace($history, ['validation_log' => $line('Validated manually', $registrantMethod)]);
rejected(fn () => $attest($contact, $unlogged));

echo "PT attestation checks passed.\n";
