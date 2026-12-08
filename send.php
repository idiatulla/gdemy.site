<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    echo json_encode(['ok' => false, 'message' => 'Метод не поддерживается.'], JSON_UNESCAPED_UNICODE);
    exit;
}

function clean_field(string $key, int $maxLen = 300): string {
    $val = isset($_POST[$key]) ? trim((string)$_POST[$key]) : '';
    $val = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $val) ?? '';
    if (function_exists('mb_substr')) {
        return mb_substr($val, 0, $maxLen, 'UTF-8');
    }
    return substr($val, 0, $maxLen);
}

// Honeypot anti-spam
if (clean_field('website', 50) !== '') {
    echo json_encode(['ok' => true, 'message' => 'Заявка отправлена!'], JSON_UNESCAPED_UNICODE);
    exit;
}

$site    = clean_field('site', 200);
$name    = clean_field('name', 100);
$contact = clean_field('contact', 100);
$plan    = clean_field('plan', 40);
$request = clean_field('request', 40);
$payment = clean_field('payment', 40);
$comment = clean_field('comment', 1500);
$consent = clean_field('consent', 10);

if ($site === '' || $name === '' || $contact === '') {
    http_response_code(400);
    echo json_encode(['ok' => false, 'message' => 'Пожалуйста, заполните все обязательные поля со звёздочкой.'], JSON_UNESCAPED_UNICODE);
    exit;
}

if ($consent !== '1') {
    http_response_code(400);
    echo json_encode(['ok' => false, 'message' => 'Подтвердите согласие на обработку персональных данных.'], JSON_UNESCAPED_UNICODE);
    exit;
}

$planLabels = [
    'landing' => 'Визитка / лендинг (10 000 ₽)',
    'company' => 'Корпоративный сайт (от 20 000 ₽)',
    'shop'    => 'Интернет-магазин (от 30 000 ₽)',
    'unknown' => 'Затрудняюсь ответить',
];

$requestLabels = [
    'consult' => 'Бесплатная диагностика',
    'restore' => 'Готовы сразу к восстановлению',
];

$paymentLabels = [
    'prepay' => 'Дистанционно, по договору с авансом',
    'office' => 'Встреча в Казани, расчёт по факту',
];

$tz = new DateTimeZone('Europe/Moscow');
$now = (new DateTimeImmutable('now', $tz))->format('d.m.Y H:i:s') . ' МСК';
$ip = $_SERVER['HTTP_X_REAL_IP'] ?? $_SERVER['REMOTE_ADDR'] ?? '';

$lines = [
    'Новая заявка с gdemy.site',
    'Дата: ' . $now,
    'Сайт: ' . $site,
    'Имя: ' . $name,
    'Контакт: ' . $contact,
];

if ($plan !== '' && isset($planLabels[$plan])) {
    $lines[] = 'Тип проекта: ' . $planLabels[$plan];
}
if ($request !== '' && isset($requestLabels[$request])) {
    $lines[] = 'Запрос: ' . $requestLabels[$request];
}
if ($payment !== '' && isset($paymentLabels[$payment])) {
    $lines[] = 'Формат работы: ' . $paymentLabels[$payment];
}
if ($comment !== '') {
    $lines[] = 'Комментарий: ' . $comment;
}
if ($ip !== '') {
    $lines[] = 'IP: ' . $ip;
}

$messageText = implode("\n", $lines);

// Резервное сохранение каждой заявки в локальный лог вне корня сайта
$logDir = '/home/gdemy/logs';
if (is_dir($logDir) && is_writable($logDir)) {
    $record = [
        'time'    => $now,
        'ip'      => $ip,
        'site'    => $site,
        'name'    => $name,
        'contact' => $contact,
        'plan'    => $plan,
        'request' => $request,
        'payment' => $payment,
        'comment' => $comment,
    ];
    @file_put_contents(
        $logDir . '/leads.log',
        json_encode($record, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n",
        FILE_APPEND | LOCK_EX
    );
}

// Загружаем секретный конфиг MAX вне веб-корня и вне Git
$configPath = '/home/gdemy/max.php';
$config = is_file($configPath) ? require $configPath : [];

$token   = is_array($config) ? trim((string)($config['token'] ?? '')) : '';
$apiBase = is_array($config) ? rtrim((string)($config['api_base'] ?? 'https://platform-api.max.ru'), '/') : 'https://platform-api.max.ru';
$userId  = is_array($config) && isset($config['user_id']) && $config['user_id'] !== '' ? (string)$config['user_id'] : '';
$chatId  = is_array($config) && isset($config['chat_id']) && $config['chat_id'] !== '' ? (string)$config['chat_id'] : '';

$sentToMax = false;
$maxError = null;

if ($token !== '' && ($userId !== '' || $chatId !== '')) {
    $query = $chatId !== '' ? ('chat_id=' . rawurlencode($chatId)) : ('user_id=' . rawurlencode($userId));
    $url = $apiBase . '/messages?' . $query;
    $payload = json_encode(['text' => $messageText], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $payload,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 10,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_HTTPHEADER     => [
            'Authorization: ' . $token,
            'Content-Type: application/json; charset=utf-8',
        ],
    ]);

    $resp = curl_exec($ch);
    $curlErr = curl_error($ch);
    $httpCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($curlErr === '' && $httpCode >= 200 && $httpCode < 300) {
        $sentToMax = true;
    } else {
        $maxError = 'HTTP ' . $httpCode . ' ' . $curlErr . ' ' . (string)$resp;
    }
} else {
    $maxError = 'MAX config missing or incomplete (/home/gdemy/max.php)';
}

if (!$sentToMax && is_dir($logDir) && is_writable($logDir)) {
    @file_put_contents(
        $logDir . '/leads-errors.log',
        '[' . $now . '] ' . $maxError . "\n",
        FILE_APPEND | LOCK_EX
    );
}

echo json_encode([
    'ok'      => true,
    'message' => 'Заявка отправлена! Переходим на страницу подтверждения…',
], JSON_UNESCAPED_UNICODE);
