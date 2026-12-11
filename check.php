<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

$raw = '';
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $raw = (string)($_POST['domain'] ?? '');
} else {
    $raw = (string)($_GET['domain'] ?? '');
}

$raw = trim($raw);
$raw = preg_replace('~^https?://~i', '', $raw) ?? '';
$raw = preg_replace('~^www\.~i', '', $raw) ?? '';
$raw = preg_split('~[/?#\s]~', $raw)[0] ?? '';
$raw = rtrim(strtolower($raw), '.');

if ($raw === '' || strlen($raw) > 253) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'message' => 'Укажите корректное доменное имя, например vash-sait.ru'], JSON_UNESCAPED_UNICODE);
    exit;
}

$displayDomain = $raw;
$asciiDomain = $raw;
if (preg_match('/[^\x20-\x7E]/', $raw)) {
    if (function_exists('idn_to_ascii')) {
        $conv = idn_to_ascii($raw, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
        if ($conv !== false && $conv !== '') {
            $asciiDomain = strtolower($conv);
        }
    }
}

if (!preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/', $asciiDomain)) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'message' => 'Неверный формат домена. Пример: vash-sait.ru'], JSON_UNESCAPED_UNICODE);
    exit;
}

// Простой rate-limit по IP: не более 15 проверок в минуту
$ip = $_SERVER['HTTP_X_REAL_IP'] ?? $_SERVER['REMOTE_ADDR'] ?? 'unknown';
$cacheDir = sys_get_temp_dir() . '/gdemy_check_cache';
if (!is_dir($cacheDir)) {
    @mkdir($cacheDir, 0750, true);
}

$rlFile = $cacheDir . '/rl_' . md5($ip) . '.json';
$now = time();
$hits = [];
if (is_file($rlFile)) {
    $data = json_decode((string)@file_get_contents($rlFile), true);
    if (is_array($data)) {
        foreach ($data as $ts) {
            if (is_int($ts) && ($now - $ts) < 60) {
                $hits[] = $ts;
            }
        }
    }
}
if (count($hits) >= 15) {
    http_response_code(429);
    echo json_encode(['ok' => false, 'message' => 'Слишком много проверок подряд. Подождите минуту и попробуйте снова.'], JSON_UNESCAPED_UNICODE);
    exit;
}
$hits[] = $now;
@file_put_contents($rlFile, json_encode($hits), LOCK_EX);

// Кэш результата на 5 минут
$cacheFile = $cacheDir . '/res_' . md5($asciiDomain) . '.json';
if (is_file($cacheFile) && ($now - (int)filemtime($cacheFile)) < 300) {
    $cached = @file_get_contents($cacheFile);
    if (is_string($cached) && $cached !== '') {
        echo $cached;
        exit;
    }
}

// 1. Проверка DNS (A и NS) + защита от SSRF
$aRecords = @dns_get_record($asciiDomain, DNS_A) ?: [];
$nsRecords = @dns_get_record($asciiDomain, DNS_NS) ?: [];

$ips = [];
$publicIps = [];
foreach ($aRecords as $rec) {
    if (!empty($rec['ip']) && is_string($rec['ip'])) {
        $ips[] = $rec['ip'];
        if (filter_var($rec['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            $publicIps[] = $rec['ip'];
        }
    }
}

$nsList = [];
foreach ($nsRecords as $rec) {
    if (!empty($rec['target']) && is_string($rec['target'])) {
        $nsList[] = strtolower(rtrim($rec['target'], '.'));
    }
}
$nsList = array_values(array_unique($nsList));

// Определяем известного хостинг-провайдера по NS
$providerHint = null;
$nsJoined = implode(' ', $nsList);
if (strpos($nsJoined, 'beget') !== false) {
    $providerHint = 'Beget';
} elseif (strpos($nsJoined, 'timeweb') !== false) {
    $providerHint = 'Timeweb';
} elseif (strpos($nsJoined, 'estt') !== false) {
    $providerHint = 'ESTT';
} elseif (strpos($nsJoined, 'reg.ru') !== false) {
    $providerHint = 'REG.RU';
} elseif (strpos($nsJoined, 'cloudflare') !== false) {
    $providerHint = 'Cloudflare';
}

// 2. Параллельные HTTP-проверки через curl_multi:
//    - live HTTPS/HTTP проверка самого сайта (только если есть публичный IP)
//    - Wayback Machine CDX API (список уникальных URL со статусом 200)
//    - Wayback Machine Available API (быстрый последний снимок)
$mh = curl_multi_init();
$handles = [];

$ua = 'Mozilla/5.0 (compatible; GdemySiteCheck/1.0; +https://gdemy.site/)';

if (!empty($publicIps)) {
    $chLive = curl_init('https://' . $asciiDomain . '/');
    curl_setopt_array($chLive, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_NOBODY         => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS      => 4,
        CURLOPT_CONNECTTIMEOUT => 4,
        CURLOPT_TIMEOUT        => 5,
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => 0,
        CURLOPT_USERAGENT      => $ua,
        CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        CURLOPT_IPRESOLVE      => CURL_IPRESOLVE_V4,
        CURLOPT_RESOLVE        => [$asciiDomain . ':443:' . $publicIps[0], $asciiDomain . ':80:' . $publicIps[0]],
    ]);
    curl_multi_add_handle($mh, $chLive);
    $handles['live'] = $chLive;
}

$cdxUrl = 'https://web.archive.org/cdx/search/cdx?url=' . rawurlencode($asciiDomain . '/*')
    . '&output=json&fl=timestamp,statuscode,original&filter=statuscode:200&collapse=urlkey&limit=100';
$chCdx = curl_init($cdxUrl);
curl_setopt_array($chCdx, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_FOLLOWLOCATION => true,
    CURLOPT_MAXREDIRS      => 3,
    CURLOPT_IPRESOLVE      => CURL_IPRESOLVE_V4,
    CURLOPT_CONNECTTIMEOUT => 4,
    CURLOPT_TIMEOUT        => 9,
    CURLOPT_USERAGENT      => $ua,
    CURLOPT_HTTPHEADER     => ['Accept: application/json'],
]);
curl_multi_add_handle($mh, $chCdx);
$handles['cdx'] = $chCdx;

$availUrl = 'https://archive.org/wayback/available?url=' . rawurlencode($asciiDomain);
$chAvail = curl_init($availUrl);
curl_setopt_array($chAvail, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_FOLLOWLOCATION => true,
    CURLOPT_MAXREDIRS      => 3,
    CURLOPT_IPRESOLVE      => CURL_IPRESOLVE_V4,
    CURLOPT_CONNECTTIMEOUT => 4,
    CURLOPT_TIMEOUT        => 8,
    CURLOPT_USERAGENT      => $ua,
    CURLOPT_HTTPHEADER     => ['Accept: application/json'],
]);
curl_multi_add_handle($mh, $chAvail);
$handles['avail'] = $chAvail;

$running = null;
do {
    $mrc = curl_multi_exec($mh, $running);
    if ($running > 0) {
        curl_multi_select($mh, 0.2);
    }
} while ($running > 0 && $mrc === CURLM_OK);

// Разбор статуса сайта
$siteStatus = [
    'state' => 'no_dns',
    'code'  => 0,
    'label' => 'DNS не настроен (A-запись не найдена)',
];

if (!empty($publicIps) && isset($handles['live'])) {
    $liveCode = (int)curl_getinfo($handles['live'], CURLINFO_HTTP_CODE);
    $liveErr  = curl_error($handles['live']);
    $liveMs   = (int)round((float)curl_getinfo($handles['live'], CURLINFO_TOTAL_TIME) * 1000);

    // Если HTTPS не ответил — быстрая проба HTTP
    if ($liveCode === 0) {
        $chHttp = curl_init('http://' . $asciiDomain . '/');
        curl_setopt_array($chHttp, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_NOBODY         => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT        => 4,
            CURLOPT_USERAGENT      => $ua,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTP,
            CURLOPT_RESOLVE        => [$asciiDomain . ':80:' . $publicIps[0]],
        ]);
        curl_exec($chHttp);
        $liveCode = (int)curl_getinfo($chHttp, CURLINFO_HTTP_CODE);
        $liveErr  = curl_error($chHttp);
        $liveMs   = (int)round((float)curl_getinfo($chHttp, CURLINFO_TOTAL_TIME) * 1000);
        curl_close($chHttp);
    }

    if ($liveCode >= 200 && $liveCode < 400) {
        $siteStatus = [
            'state' => 'up',
            'code'  => $liveCode,
            'label' => 'Отвечает (HTTP ' . $liveCode . ', ' . $liveMs . ' мс)',
        ];
    } elseif ($liveCode >= 400) {
        $siteStatus = [
            'state' => 'error',
            'code'  => $liveCode,
            'label' => 'Ошибка сервера (HTTP ' . $liveCode . ')',
        ];
    } else {
        $siteStatus = [
            'state' => 'down',
            'code'  => 0,
            'label' => 'Не отвечает (сайт недоступен)',
        ];
    }
} elseif (!empty($ips)) {
    $siteStatus = [
        'state' => 'down',
        'code'  => 0,
        'label' => 'Указывает на непубличный IP',
    ];
}

// Разбор Wayback Machine (CDX + Available)
$cdxBody  = (string)curl_multi_getcontent($handles['cdx']);
$cdxCode  = (int)curl_getinfo($handles['cdx'], CURLINFO_HTTP_CODE);
$availBody = (string)curl_multi_getcontent($handles['avail']);
$availCode = (int)curl_getinfo($handles['avail'], CURLINFO_HTTP_CODE);

foreach ($handles as $ch) {
    curl_multi_remove_handle($mh, $ch);
    curl_close($ch);
}
curl_multi_close($mh);

function format_wb_ts(string $ts): ?string {
    if (!preg_match('/^(\d{4})(\d{2})(\d{2})/', $ts, $m)) {
        return null;
    }
    return $m[3] . '.' . $m[2] . '.' . $m[1];
}

$pagesCount = 0;
$hasMorePages = false;
$latestTs = '';
$earliestTs = '';
$archiveReachable = false;

if ($cdxCode === 200 && $cdxBody !== '') {
    $rows = json_decode($cdxBody, true);
    if (is_array($rows)) {
        $archiveReachable = true;
        if (count($rows) > 1) {
            array_shift($rows); // убираем заголовок ["timestamp","statuscode","original"]
            $pagesCount = count($rows);
            if ($pagesCount >= 100) {
                $hasMorePages = true;
            }
            foreach ($rows as $row) {
                if (!empty($row[0]) && is_string($row[0])) {
                    if ($latestTs === '' || $row[0] > $latestTs) {
                        $latestTs = $row[0];
                    }
                    if ($earliestTs === '' || $row[0] < $earliestTs) {
                        $earliestTs = $row[0];
                    }
                }
            }
        }
    }
}

$closestUrl = null;
$cdxOk = $archiveReachable;
if ($availCode === 200 && $availBody !== '') {
    $av = json_decode($availBody, true);
    if (is_array($av)) {
        $archiveReachable = true;
        $snap = $av['archived_snapshots']['closest'] ?? null;
        if (is_array($snap) && !empty($snap['available'])) {
            $ts = (string)($snap['timestamp'] ?? '');
            if ($ts !== '' && ($latestTs === '' || $ts > $latestTs)) {
                $latestTs = $ts;
            }
            if (!empty($snap['url']) && is_string($snap['url'])) {
                $closestUrl = $snap['url'];
            }
            if ($pagesCount === 0) {
                $pagesCount = 1;
            }
        }
    }
}

$closestOnly = (!$cdxOk && $closestUrl !== null);

// Формируем вердикт
$verdictLevel = 'unknown';
$verdictTitle = 'Нужна углублённая проверка';
$verdictText  = 'Веб-архив временно отвечает медленно или не вернул данных. Проверьте ссылки ниже или отправьте домен на бесплатный ручной разбор — посмотрим кэш Яндекса, Google и альтернативные архивы.';

if ($archiveReachable) {
    if ($pagesCount >= 5) {
        $verdictLevel = 'high';
        $verdictTitle = 'Высокие шансы на восстановление';
        $verdictText  = 'В Веб-архиве найдено ' . ($hasMorePages ? 'более 100' : (string)$pagesCount)
            . ' сохранённых страниц со статусом 200 OK. Большую часть структуры, текстов и URL можно восстановить.';
    } elseif ($closestOnly) {
        $verdictLevel = 'high';
        $verdictTitle = 'В Веб-архиве найдены копии сайта';
        $verdictText  = 'Wayback Machine подтвердил наличие рабочего снимка сайта'
            . ($latestTs !== '' ? ' (последний снимок: ' . format_wb_ts($latestTs) . ')' : '')
            . '. Отправьте домен на бесплатный разбор — оценим полное число страниц и сроки сборки.';
    } elseif ($pagesCount >= 1) {
        $verdictLevel = 'medium';
        $verdictTitle = 'Частичные копии найдены';
        $verdictText  = 'В Веб-архиве найдены снимки (' . $pagesCount . ' стр.). Остальные страницы и медиа проверим в кэше Яндекса, Google и по вашим материалам.';
    } else {
        $verdictLevel = 'low';
        $verdictTitle = 'В Wayback Machine снимков не найдено';
        $verdictText  = 'Это ещё не конец: проверим индекс Яндекса и Google, Archive.today, Вебвизор, карточки на площадках и ваши локальные файлы.';
    }
}

$result = [
    'ok'       => true,
    'domain'   => $displayDomain,
    'ascii'    => $asciiDomain,
    'dns'      => [
        'has_a'    => !empty($ips),
        'ip'       => $ips[0] ?? null,
        'ns'       => array_slice($nsList, 0, 3),
        'provider' => $providerHint,
    ],
    'site'     => $siteStatus,
    'archive'  => [
        'reachable'     => $archiveReachable,
        'pages'         => $pagesCount,
        'more'          => $hasMorePages,
        'closest_only'  => $closestOnly,
        'latest_date'   => $latestTs !== '' ? format_wb_ts($latestTs) : null,
        'earliest_date' => $earliestTs !== '' ? format_wb_ts($earliestTs) : null,
        'closest_url'   => $closestUrl,
    ],
    'verdict'  => [
        'level' => $verdictLevel,
        'title' => $verdictTitle,
        'text'  => $verdictText,
    ],
    'links'    => [
        'wayback' => 'https://web.archive.org/web/*/' . $asciiDomain . '/*',
        'yandex'  => 'https://yandex.ru/search/?text=' . rawurlencode('site:' . $displayDomain),
        'google'  => 'https://www.google.com/search?q=' . rawurlencode('site:' . $displayDomain),
        'whois'   => 'https://whois.ru/' . rawurlencode($asciiDomain),
    ],
];

$json = json_encode($result, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
if ($archiveReachable && is_string($json)) {
    @file_put_contents($cacheFile, $json, LOCK_EX);
}

echo $json;
