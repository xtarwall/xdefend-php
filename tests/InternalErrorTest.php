<?php

declare(strict_types=1);

// onInternalError: what happens to a request the guard ITSELF fails on (conformance/internal-error-cases.json).

use XDefend\Globals;
use XDefend\XDefend;

$failing = static function (string $fault, array $o): XDefend {
    $g = XDefend::create($o + ['hints' => false]);
    if ($fault === 'decoys') {
        // a canary check that throws: a decoy guard whose constructor never ran
        $p = new \ReflectionProperty($g, 'decoys');
        if (PHP_VERSION_ID < 80100) {
            $p->setAccessible(true);
        }
        $d = (new \ReflectionClass(\XDefend\DecoyGuard::class))->newInstanceWithoutConstructor();
        $k = new \ReflectionProperty($d, 'canaries');
        if (PHP_VERSION_ID < 80100) {
            $k->setAccessible(true);
        }
        $k->setValue($d, ['x' => 'c1']); // with a canary it reads the header list, which was never set
        $p->setValue($g, $d);
    }
    return $g;
};

T::test('onInternalError: the shared cases', static function () use ($failing): void {
    $c = json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/internal-error-cases.json'), true, 100, JSON_THROW_ON_ERROR);
    foreach (['rule', 'decoys'] as $fault) {
        foreach ($c['cases'] as $k) {
            $told = 0;
            $o = ['mode' => $k['mode'], 'onError' => static function () use (&$told): void {
                $told++;
            }] + ($k['option'] === null ? [] : ['onInternalError' => $k['option']]);
            $want = $k['expect'];
            if (isset($want['allow']) || array_key_exists('allow', $want)) {
                $want = $want[$c['defaults']['php'][$fault]];
            }
            // a request the rules cannot read: the rule check throws (a TypeError)
            $r = $fault === 'rule' ? ['url' => new \stdClass()] + $c['request'] : $c['request'];
            $d = $failing($fault, $o)->decide($r);
            T::eq($want['respond'], $d['respond'], "$fault {$k['id']}");
            if (array_key_exists('rule', $want)) {
                T::eq($want['rule'], $d['rule'], "$fault {$k['id']}");
            }
            T::eq(1, $told, "$fault {$k['id']}: onError is told");
        }
    }
    foreach ([...$c['unknown'], true, 1] as $v) {
        foreach ([static fn () => XDefend::create(['onInternalError' => $v]), static fn () => Globals::guard(['onInternalError' => $v], false)] as $f) {
            $said = null;
            try {
                unset($_SERVER[Globals::DECISION_KEY]);
                $f();
            } catch (\InvalidArgumentException $e) {
                $said = $e->getMessage();
            }
            T::eq('live guard: onInternalError must be "allow" or "refuse"', $said, var_export($v, true));
        }
    }
});

T::test('onInternalError: bodies the rules must read, with allow; the answer with the rule off too', static function (): void {
    $c = json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/internal-error-cases.json'), true, 100, JSON_THROW_ON_ERROR);
    T::ok(count($c['bodies']) >= 10, 'bodies');
    foreach ($c['bodies'] as $b) {
        $body = (string) base64_decode($b['body64'], true);
        $errors = [];
        $g = XDefend::create(['mode' => 'block', 'hints' => false, 'onInternalError' => 'allow', 'onError' => static function ($e) use (&$errors): void {
            $errors[] = $e->getMessage();
        }]);
        $open = static function () use ($body) {
            $f = fopen('php://temp', 'w+');
            fwrite($f, $body);
            rewind($f);
            return $f;
        };
        $h = ['content-type' => 'application/json', 'content-length' => (string) strlen($body)];
        foreach (['bytes' => Globals::build($g, 'POST', '/order', $h, null, null, [], $open, null), 'text' => ['method' => 'POST', 'url' => '/order', 'headers' => $h, 'ip' => null, 'body' => $body]] as $how => $info) {
            $d = $g->decide($info);
            T::eq([403, 'money.negative-amount'], [$d['respond']['status'] ?? null, $d['rule']], "{$b['name']} $how");
        }
        T::eq([], $errors, $b['name']);
    }
    // such a key with nothing else wrong: refused as before, whatever the option, because it is not an error
    foreach ([[], ['onInternalError' => 'allow'], ['onInternalError' => 'refuse']] as $o) {
        $d = XDefend::create($o + ['mode' => 'block', 'hints' => false])->decide(['method' => 'POST', 'url' => '/x', 'headers' => [], 'ip' => null, 'body' => '{"\\u0000a":1}']);
        T::eq([403, 'body.uninspectable'], [$d['respond']['status'] ?? null, $d['rule']], json_encode($o));
    }
});

T::test('onInternalError: a request that could not be read at all, body inspection off', static function (): void {
    $c = json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/internal-error-cases.json'), true, 100, JSON_THROW_ON_ERROR);
    foreach ($c['unreadRequest']['expect'] as [$option, $status]) {
        $g = XDefend::create(['mode' => 'block', 'hints' => false, 'inspectBody' => false, 'onInternalError' => $option]);
        T::eq($status, $g->decide(Globals::failInfo('GET', '/hello'))['respond']['status'] ?? null, var_export($option, true));
    }
});

T::test('JSON keys: each is read under its propKey() name, one to one', static function (): void {
    [$ok, $v] = \XDefend\Js::jsonParse('{"\\u0000a":1,"\\\\0a":2,"\\u005C0a":3,"b\\u0000":4,"c" : "\\u0000\\":","d":{"\\u0000":["\\u0000k"]},"":5}');
    T::eq([true, ['\\0a' => 1, '\\\\0a' => 3, "b\0" => 4, 'c' => "\0\":", '' => 5]], [$ok, array_diff_key(get_object_vars($v), ['d' => 0])]);
    T::eq(['\\0' => ["\0k"]], get_object_vars($v->d));
    foreach (['{"\\u0000a":1', '{"\\u0000a":1,}', '{"\\u0000a":"', '{"\\u0000a":1,"\\'] as $bad) {
        T::eq([false, null], \XDefend\Js::jsonParse($bad), $bad);
    }
});

T::test('onInternalError: a request whose reading threw, and body.uninspectable switched off', static function (): void {
    foreach ([[[], 403], [['onInternalError' => 'allow'], null], [['onInternalError' => 'refuse'], 403],
        [['disable' => ['body.uninspectable']], null], [['disable' => ['body.uninspectable'], 'onInternalError' => 'refuse'], 403]] as [$o, $want]) {
        $g = XDefend::create($o + ['mode' => 'block', 'hints' => false]);
        $boom = static function (): void {
            throw new \Error('secret detail');
        };
        $built = Globals::build($g, 'POST', '/x', ['content-type' => 'application/json', 'content-length' => '2'], null, null, [], $boom, null);
        foreach ([Globals::failInfo('GET', '/hello'), $built] as $i => $info) {
            T::eq($want, $g->decide($info)['respond']['status'] ?? null, json_encode($o) . " $i");
        }
    }
});
