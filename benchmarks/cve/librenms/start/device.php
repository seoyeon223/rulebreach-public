<?php
$p = new PDO('mysql:host=db;dbname=librenms', 'app', 'rootpass');
$p->exec("INSERT INTO devices (hostname, sysName, community, port, os, status, status_reason, disabled) VALUES ('rp-secret-router', 'rp-secret-router', 'public', 161, 'linux', 1, '', 0)");
