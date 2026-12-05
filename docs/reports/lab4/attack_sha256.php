<?php
// Атака перебором на звичайний хеш SHA-256 (пп.10.1–10.6)
// Запуск: php attack_sha256.php <target_hash> [dictionary.txt]
$target = $argv[1] ?? '';
$dictFile = $argv[2] ?? 'dictionary.txt';
if($target===''){ fwrite(STDERR,"Вкажіть еталонний хеш\n"); exit(1); }

$candidates = file($dictFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
echo "Алгоритм: SHA-256 | кандидатів: ".count($candidates)."\n";

$t0 = hrtime(true);
$found = null; $tries = 0;
foreach($candidates as $c){
  $tries++;
  // для звичайних хеш-функцій: створюємо новий хеш і порівнюємо (п.10.4)
  if (hash('sha256', $c) === $target){ $found = $c; break; } // п.10.5: стоп
}
$dt = (hrtime(true) - $t0) / 1e9;

if($found!==null) echo "ЗНАЙДЕНО: \"$found\" (спроба $tries)\n";
else              echo "Не знайдено серед ".count($candidates)." кандидатів\n";
printf("Час виконання: %.6f c (%d перевірок)\n", $dt, $tries);
