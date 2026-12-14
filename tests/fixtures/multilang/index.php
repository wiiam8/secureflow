<?php
$x = $_GET['x'];
eval($x);
system($x);
$o = unserialize($x);
$h = md5($x);
