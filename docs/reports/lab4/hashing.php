<?php
// ЛР №4 — формування рядків та хешів (пп. 2–9, 11–12)
// Запуск: php hashing.php

function bytes($s){ return strlen($s); }           // довжина у БАЙТАХ (UTF-8)
function show($label,$s){ printf("%-28s | bytes=%2d | \"%s\"\n",$label,bytes($s),$s); }

echo "=== п.2 Базовий рядок ===\n";
$base_raw = "2026_kbzi-23-1_Kaliy_6_";             // [рік]_[група]_[прізвище]_[варіант]_
show("Базовий (сирий)", $base_raw);

echo "\n=== п.3 Доповнення до 72 байтів символом '_' ===\n";
$need = 72 - bytes($base_raw);
$base = $base_raw . str_repeat("_", $need);         // це наш БАЗОВИЙ рядок S1 (72 байти)
echo "Додано символів '_': $need\n";
show("S1 (базовий, 72 байти)", $base);

echo "\n=== пп.4–7 Чотири рядки ===\n";
$S1 = $base;                                        // 72 байти
$S2 = $base . "1";                                  // п.5: +'1'  -> 73 байти
$rnd = "";                                          // п.6: +10 псевдовипадкових символів
$alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
for($i=0;$i<10;$i++){ $rnd .= $alphabet[random_int(0,strlen($alphabet)-1)]; }
$S3 = $base . $rnd;                                 // 82 байти
$S4 = substr($base, 0, -1);                         // п.7: видалити один '_' з кінця -> 71 байт
echo "Псевдовипадкові 10 символів (п.6): $rnd\n";
show("S1", $S1);
show("S2 = S1 + '1'", $S2);
show("S3 = S1 + rnd10", $S3);
show("S4 = S1 без останнього '_'", $S4);

echo "\n=== пп.4–7 Хеші bcrypt (cost=10 за замовчуванням) ===\n";
$H1 = password_hash($S1, PASSWORD_BCRYPT);
$H2 = password_hash($S2, PASSWORD_BCRYPT);
$H3 = password_hash($S3, PASSWORD_BCRYPT);
$H4 = password_hash($S4, PASSWORD_BCRYPT);
echo "Хеш №1: $H1\n";
echo "Хеш №2: $H2\n";
echo "Хеш №3: $H3\n";
echo "Хеш №4: $H4\n";

echo "\n=== п.8 Попарна перевірка (4 хеші × 4 рядки) ===\n";
$S = ["S1"=>$S1,"S2"=>$S2,"S3"=>$S3,"S4"=>$S4];
$H = ["H1"=>$H1,"H2"=>$H2,"H3"=>$H3,"H4"=>$H4];
printf("%-6s", "");
foreach($S as $sn=>$sv) printf("%-6s",$sn);
echo "\n";
foreach($H as $hn=>$hv){
  printf("%-6s",$hn);
  foreach($S as $sn=>$sv){
    printf("%-6s", password_verify($sv,$hv) ? "OK" : "-");
  }
  echo "\n";
}

echo "\n=== п.9 Рядок pass ===\n";
$pass = "pass:Kaliy";
show("pass", $pass);

echo "\n=== п.11 Хеш №5 (SHA-256 від pass) ===\n";
$H5 = hash("sha256", $pass);
echo "Хеш №5 (SHA-256): $H5\n";

echo "\n=== п.12 Хеш №6 (bcrypt cost=12 від pass) ===\n";
$H6 = password_hash($pass, PASSWORD_BCRYPT, ["cost"=>12]);
echo "Хеш №6 (bcrypt,12): $H6\n";
echo "info H6: "; print_r(password_get_info($H6)["options"]);

// зберегти значення для скриптів атаки
file_put_contents("values.env",
  "H5=$H5\nH6=$H6\nPASS=$pass\nRND=$rnd\n".
  "H1=$H1\nH2=$H2\nH3=$H3\nH4=$H4\n");
