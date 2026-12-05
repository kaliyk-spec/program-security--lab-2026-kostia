<?php
// Драйвер п.13: читає values.env і запускає обидві атаки з коректним екрануванням
$env = [];
foreach(file('values.env', FILE_IGNORE_NEW_LINES|FILE_SKIP_EMPTY_LINES) as $line){
  [$k,$v] = explode('=', $line, 2); $env[$k]=$v;
}
function run($script,$hash){
  $cmd = 'php '.escapeshellarg($script).' '.escapeshellarg($hash).' dictionary.txt';
  echo shell_exec($cmd);
}
echo "================= п.13 АТАКА НА ХЕШ №5 (SHA-256) =================\n";
echo "Еталон H5 = {$env['H5']}\n";
run('attack_sha256.php', $env['H5']);
echo "\n================= п.13 АТАКА НА ХЕШ №6 (bcrypt cost=12) =========\n";
echo "Еталон H6 = {$env['H6']}\n";
run('attack_bcrypt.php', $env['H6']);
