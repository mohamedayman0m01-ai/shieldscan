<?php
$page = $_GET['page'];
include($page);
$res = mysqli_query($conn, "SELECT * FROM users WHERE id=" . $_GET['id']);
?>
