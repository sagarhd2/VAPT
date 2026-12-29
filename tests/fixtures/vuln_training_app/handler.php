<?php
// Isolated local PHP training fixture for Phase 4 static analysis testing
function handle_unsafe_php($conn) {
    $id = $_GET['id'];
    $res = mysqli_query($conn, "SELECT * FROM products WHERE id = " . $id);
    echo "<p>Product: " . $_GET['name'] . "</p>";
    $obj = unserialize($_POST['payload']);
    return [$res, $obj];
}

function handle_safe_php($conn) {
    $id = intval($_GET['id']);
    $stmt = $conn->prepare("SELECT * FROM products WHERE id = ?");
    $stmt->bind_param("i", $id);
    $stmt->execute();
    echo "<p>Product: " . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8') . "</p>";
    return $stmt;
}
?>
