<?php
// A link service of the second start. It keeps one locked text under each name for ever. Only who has
// the five words knows the name. ../maker/README.md says how to put it up.
//   POST NAME      gives the text under this name, or nothing when there is none
//   POST NAMETEXT  the same, but a name that has no text yet gets this one first
// So nobody can change a text or see which names there are. The name never stands in the address of the
// page, because web servers write addresses down.
error_reporting(0); // its faults stand in no log
http_response_code(500); // until all of it has worked
$asked = file_get_contents('php://input', length: 305); // one sign more than it takes
if (!preg_match('/^([0-9a-f]{28})([0-9a-f]{276})?$/D', $asked, $part)) {
    http_response_code(400);
    exit;
}
// beside the folder of the website. Apache gives out no file that begins with .ht, wherever it lies
$file = dirname(__DIR__, 2) . '/.ht' . basename(__DIR__); // two services on one host have two lists
umask(077); // nobody else on the same computer can read it
$list = new PDO("sqlite:$file");
$list->exec('PRAGMA max_page_count = 1000000'); // 4 GB. Then no new name gets in, the old ones stay
$list->exec('CREATE TABLE IF NOT EXISTS links (name PRIMARY KEY, text) WITHOUT ROWID');
// about one new name a second from everybody together, so a flood needs months to fill it
if (isset($part[2]) && time() != filemtime($file)) {
    $list->prepare('INSERT OR IGNORE INTO links VALUES (?, ?)')->execute([$part[1], $part[2]]);
}
$found = $list->prepare('SELECT text FROM links WHERE name = ?');
$found->execute([$part[1]]);
http_response_code(200);
echo $found->fetchColumn();
