<?php

declare(strict_types=1);

use XDefend\Body;
use XDefend\XDefend;

// A report-only body view must never suppress a hard rule that matches a LATER view of the same body.
T::test('guard-misses: a report-only body view never suppresses a later view hard refusal', static function (): void {
    $g = XDefend::create(['mode' => 'block', 'hints' => false]);
    $soft = Body::info('json', null, '{"body":"<script>x</script>"}', true, 'application/json', 102400)[0][0];
    $hard = Body::info('json', null, '{"u":"http://169.254.169.254/latest"}', true, 'application/json', 102400)[0][0];

    $d = $g->decide(['method' => 'POST', 'url' => '/x', 'headers' => [], 'ip' => '203.0.113.9', 'views' => [$soft, $hard]]);
    T::eq('ssrf.metadata-host', $d['rule'], 'the later view SSRF refusal must win over the first view content report');
    T::eq(403, $d['respond']['status']);

    // reverse order: the hard view decides at once
    $d = $g->decide(['method' => 'POST', 'url' => '/x', 'headers' => [], 'ip' => '203.0.113.10', 'views' => [$hard, $soft]]);
    T::eq('ssrf.metadata-host', $d['rule']);
    T::eq(403, $d['respond']['status']);

    // a report-only match is never refused in block mode
    $soft2 = Body::info('json', null, '{"body":"hello"}', true, 'application/json', 102400)[0][0];
    $d = $g->decide(['method' => 'POST', 'url' => '/x', 'headers' => [], 'ip' => '203.0.113.11', 'views' => [$soft, $soft2]]);
    T::eq(null, $d['respond'], 'a report-only match is never refused in block mode');
    T::eq('xss.stored-script', $d['rule']);
});

// one guard answers an alternating stream of hard refusals and report-only matches; each keeps its own verdict
T::test('guard-misses: sequential reuse keeps each verdict (no state bleed between requests)', static function (): void {
    $g = XDefend::create(['mode' => 'block', 'hints' => false]);
    // a hard refusal (SSRF) and a report-only content hit, reused sequentially, must each keep their own verdict
    $ssrf = Body::info('json', null, '{"u":"http://169.254.169.254/latest/meta-data/"}', true, 'application/json', 102400)[0][0];
    $body = Body::info('json', null, '{"body":"<script>x</script>"}', true, 'application/json', 102400)[0][0];
    for ($i = 0; $i < 40; $i++) {
        $r = $g->decide(['method' => 'POST', 'url' => '/x', 'headers' => [], 'ip' => '198.' . ($i % 200 + 1) . '.100.1', 'views' => [$ssrf]]);
        T::eq(403, $r['respond']['status'] ?? null, 'hard refusal #' . $i);
        T::eq('ssrf.metadata-host', $r['rule']);
        $o = $g->decide(['method' => 'POST', 'url' => '/x', 'headers' => [], 'ip' => '198.' . ($i % 200 + 1) . '.100.2', 'views' => [$body]]);
        T::eq(null, $o['respond'], 'content report #' . $i . ' must not be refused');
    }
});

T::test('a report-only check that reaches a regex engine limit is no match, never a refusal', static function (): void {
    foreach (['{"tip":"' . str_repeat(' ', 1_000_000) . 'x"}', '{"tip":"' . str_repeat('\\n', 300_000) . 'x"}', '{"gratuity":["' . str_repeat('\\n', 300_000) . '"]}', '{"gratuity":[' . str_repeat('"aaaaaaaa",', 90_000) . '"x"]}'] as $body) {
        $g = XDefend::create(['mode' => 'block', 'hints' => false]);
        $d = $g->decide(['method' => 'POST', 'url' => '/x', 'headers' => [], 'ip' => '203.0.113.9', 'views' => [$body]]);
        T::eq(null, $d['respond'], substr($body, 0, 14));
    }
});

T::test('strict uploads: an unread upload is the only report, also when a report-only rule matches', static function (): void {
    foreach (['block' => 'blocked', 'observe' => 'observed'] as $mode => $action) {
        $events = [];
        $g = XDefend::create(['mode' => $mode, 'strictUploads' => true, 'hints' => false, 'onEvent' => static function ($e) use (&$events) { $events[] = [$e['ruleId'], $e['action']]; }]);
        $d = $g->decide(['method' => 'POST', 'url' => '/u?tip=-5', 'headers' => [], 'ip' => '203.0.113.90', 'unread' => 'unscanned']);
        T::eq('body.unscanned', $d['rule']);
        T::eq([['body.unscanned', $action]], $events);
    }
});
