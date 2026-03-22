<?php
require_once '../config/init.php';

// Check authentication
if (!isset($_SESSION['user_id'])) {
    header('Location: ../include/login.php');
    exit;
}

$user_id = $_SESSION['user_id'];

$upload_dir = __DIR__ . '/upload/';
if (!file_exists($upload_dir)) {
    mkdir($upload_dir, 0777, true);
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// ================================================================
// XỬ LÝ POST
// ================================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $error_message = "Yêu cầu không hợp lệ! Vui lòng thử lại.";
    } else {

        // Upload avatar cá nhân
        if (isset($_FILES['avatar_upload'])) {
            header('Content-Type: application/json');
            $file = $_FILES['avatar_upload'];
            $allowed_types = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];
            if (in_array($file['type'], $allowed_types) && $file['size'] <= 5000000) {
                $extension = pathinfo($file['name'], PATHINFO_EXTENSION);
                $filename  = 'avatar_' . $user_id . '_' . time() . '.' . $extension;
                if (move_uploaded_file($file['tmp_name'], $upload_dir . $filename)) {
                    $s = $pdo->prepare("SELECT avatar FROM users WHERE id = ?");
                    $s->execute([$user_id]);
                    $cu = $s->fetch();
                    if (!empty($cu['avatar']) && !preg_match('/^upload\/default_avatar_/', $cu['avatar']) && file_exists(__DIR__ . '/' . $cu['avatar'])) {
                        unlink(__DIR__ . '/' . $cu['avatar']);
                    }
                    $ap = 'upload/' . $filename;
                    $u  = $pdo->prepare("UPDATE users SET avatar = ? WHERE id = ?");
                    echo $u->execute([$ap, $user_id]) ? json_encode(['success' => true, 'avatar' => $ap]) : json_encode(['success' => false, 'message' => 'Lỗi cập nhật database']);
                } else {
                    echo json_encode(['success' => false, 'message' => 'Lỗi upload file']);
                }
            } else {
                echo json_encode(['success' => false, 'message' => 'File không hợp lệ hoặc quá lớn (tối đa 5MB)']);
            }
            exit;
        }

        // Chọn avatar mặc định
        if (isset($_POST['select_default_avatar'])) {
            header('Content-Type: application/json');
            $ap = $_POST['avatar_path'];
            if (file_exists(__DIR__ . '/' . $ap)) {
                $s = $pdo->prepare("SELECT avatar FROM users WHERE id = ?");
                $s->execute([$user_id]);
                $cu = $s->fetch();
                if (!empty($cu['avatar']) && !preg_match('/^upload\/default_avatar_/', $cu['avatar']) && file_exists(__DIR__ . '/' . $cu['avatar'])) {
                    unlink(__DIR__ . '/' . $cu['avatar']);
                }
                $u = $pdo->prepare("UPDATE users SET avatar = ? WHERE id = ?");
                echo $u->execute([$ap, $user_id]) ? json_encode(['success' => true, 'avatar' => $ap]) : json_encode(['success' => false, 'message' => 'Lỗi cập nhật avatar']);
            } else {
                echo json_encode(['success' => false, 'message' => 'File không tồn tại']);
            }
            exit;
        }

        // Cập nhật thông tin
        if (isset($_POST['update_profile'])) {
            $full_name = trim($_POST['full_name']);
            $username  = trim($_POST['username']);
            $email     = trim($_POST['email']);
            if (empty($full_name) || empty($username) || empty($email)) {
                $error_message = 'Vui lòng điền đầy đủ thông tin!';
            } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                $error_message = 'Định dạng email không hợp lệ!';
            } else {
                $cu = $pdo->prepare("SELECT id FROM users WHERE username = ? AND id != ?");
                $cu->execute([$username, $user_id]);
                $ce = $pdo->prepare("SELECT id FROM users WHERE email = ? AND id != ?");
                $ce->execute([$email, $user_id]);
                if ($cu->fetch()) {
                    $error_message = 'Tên đăng nhập đã được sử dụng!';
                } elseif ($ce->fetch()) {
                    $error_message = 'Email đã được sử dụng cho tài khoản khác!';
                } else {
                    $u = $pdo->prepare("UPDATE users SET full_name = ?, username = ?, email = ? WHERE id = ?");
                    if ($u->execute([$full_name, $username, $email, $user_id])) {
                        $_SESSION['username']  = $username;
                        $_SESSION['full_name'] = $full_name;
                        $success_message = 'Cập nhật thông tin thành công!';
                    } else {
                        $error_message = 'Có lỗi xảy ra, vui lòng thử lại!';
                    }
                }
            }
        }

        // Đổi mật khẩu
        if (isset($_POST['change_password'])) {
            $cur = $_POST['current_password'];
            $new = $_POST['new_password'];
            $con = $_POST['confirm_password'];
            if (empty($cur) || empty($new) || empty($con)) {
                $error_message = 'Vui lòng điền đầy đủ thông tin mật khẩu!';
            } elseif ($new !== $con) {
                $error_message = 'Mật khẩu mới không khớp!';
            } elseif (strlen($new) < 6) {
                $error_message = 'Mật khẩu mới phải có ít nhất 6 ký tự!';
            } else {
                $s = $pdo->prepare("SELECT password FROM users WHERE id = ?");
                $s->execute([$user_id]);
                $ud = $s->fetch();
                if (password_verify($cur, $ud['password'])) {
                    $u = $pdo->prepare("UPDATE users SET password = ? WHERE id = ?");
                    $success_message = $u->execute([password_hash($new, PASSWORD_DEFAULT), $user_id]) ? 'Đổi mật khẩu thành công!' : 'Có lỗi xảy ra!';
                    if (!$u->execute([password_hash($new, PASSWORD_DEFAULT), $user_id])) $error_message = 'Có lỗi xảy ra, vui lòng thử lại!';
                } else {
                    $error_message = 'Mật khẩu hiện tại không đúng!';
                }
            }
        }
    }
}

// ================================================================
// LẤY DỮ LIỆU
// ================================================================
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$user_id]);
$user = $stmt->fetch();

$user_roles = getUserRoles($user_id);

// Lấy permissions đầy đủ (có display_name, module, description)
$perm_stmt = $pdo->prepare("
    SELECT DISTINCT p.name, p.display_name, p.module, p.description
    FROM permissions p
    INNER JOIN role_permissions rp ON p.id = rp.permission_id
    INNER JOIN user_roles ur ON rp.role_id = ur.role_id
    WHERE ur.user_id = ?
    ORDER BY p.module, p.display_name
");
$perm_stmt->execute([$user_id]);
$user_permissions = $perm_stmt->fetchAll();

$act_stmt = $pdo->prepare("SELECT * FROM activity_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT 5");
$act_stmt->execute([$user_id]);
$recent_activities = $act_stmt->fetchAll();

$default_avatars = [];
if (is_dir($upload_dir)) {
    foreach (scandir($upload_dir) as $f) {
        if (preg_match('/^default_avatar_\d+\.(jpg|jpeg|png|gif|webp)$/i', $f)) {
            $default_avatars[] = 'upload/' . $f;
        }
    }
}

$module_names = [
    'dashboard' => '📊 Bảng Điều Khiển', 'products' => '☕ Sản Phẩm',
    'categories' => '📁 Danh Mục',       'orders'   => '🛒 Đơn Hàng',
    'inventory'  => '📦 Kho Hàng',       'coupons'  => '🏷️ Mã Giảm Giá',
    'reviews'    => '⭐ Đánh Giá',        'reports'  => '📈 Báo Cáo',
    'users'      => '👥 Người Dùng',      'settings' => '⚙️ Cài Đặt',
];
?>
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Trang cá nhân - Cafe Manager</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/bootstrap/5.3.0/css/bootstrap.min.css">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <link rel="stylesheet" href="../assets/cssad/profile.css">
</head>
<body>

<button class="mobile-menu-toggle" id="mobileMenuToggle"><i class="fas fa-bars"></i></button>

<div class="layout-container">
    <?php include 'sidebar.php'; ?>

    <div class="main-content">

        <div class="header-section">
            <div class="header-title">
                <div class="header-icon"><i class="fas fa-user"></i></div>
                <div><h1>Trang Cá Nhân</h1><p>Quản lý thông tin tài khoản của bạn</p></div>
            </div>
            <button class="manage-defaults-btn" id="manageDefaultsBtn">
                <i class="fas fa-images"></i> Thêm avatar mặc định
            </button>
        </div>

        <div class="profile-card">
            <div class="profile-header">
                <div class="profile-avatar">
                    <?php if (!empty($user['avatar']) && file_exists(__DIR__ . '/' . $user['avatar'])): ?>
                        <img src="<?php echo htmlspecialchars($user['avatar']); ?>?t=<?php echo time(); ?>" alt="Avatar" class="avatar-img">
                    <?php else: ?>
                        <i class="fas fa-user"></i>
                    <?php endif; ?>
                    <button class="avatar-edit-btn" id="avatarEditBtn" title="Thay đổi avatar">
                        <i class="fas fa-pen"></i>
                    </button>
                </div>
                <h2 class="profile-name"><?php echo htmlspecialchars($user['full_name']); ?></h2>
                <span class="profile-role">
                    <i class="fas fa-shield-alt me-1"></i>
                    <?php echo htmlspecialchars(!empty($user_roles) ? $user_roles[0]['display_name'] : $user['role']); ?>
                </span>
                <?php if (!empty($user_roles)): ?>
                    <div class="profile-roles-badge mt-2">
                        <?php foreach ($user_roles as $r): ?>
                            <span class="badge bg-primary"><i class="fas fa-badge me-1"></i><?php echo htmlspecialchars($r['display_name']); ?></span>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </div>

            <div class="profile-body">
                <div id="alertContainer">
                    <?php if (!empty($success_message)): ?>
                        <div class="alert alert-success auto-hide"><i class="fas fa-check-circle"></i> <span><?php echo htmlspecialchars($success_message); ?></span></div>
                    <?php endif; ?>
                    <?php if (!empty($error_message)): ?>
                        <div class="alert alert-danger auto-hide"><i class="fas fa-exclamation-circle"></i> <span><?php echo htmlspecialchars($error_message); ?></span></div>
                    <?php endif; ?>
                </div>

                <!-- TABS: Bootstrap 5 — bắt buộc dùng <button> + data-bs-target -->
                <ul class="nav nav-tabs" id="profileTabs" role="tablist">
                    <li class="nav-item" role="presentation">
                        <button class="nav-link active" data-bs-toggle="tab" data-bs-target="#info" type="button" role="tab" aria-selected="true">
                            <i class="fas fa-info-circle me-2"></i>Thông tin
                        </button>
                    </li>
                    <li class="nav-item" role="presentation">
                        <button class="nav-link" data-bs-toggle="tab" data-bs-target="#permissions" type="button" role="tab" aria-selected="false">
                            <i class="fas fa-lock me-2"></i>Quyền Hạn
                        </button>
                    </li>
                    <li class="nav-item" role="presentation">
                        <button class="nav-link" data-bs-toggle="tab" data-bs-target="#edit" type="button" role="tab" aria-selected="false">
                            <i class="fas fa-edit me-2"></i>Chỉnh sửa
                        </button>
                    </li>
                    <li class="nav-item" role="presentation">
                        <button class="nav-link" data-bs-toggle="tab" data-bs-target="#security" type="button" role="tab" aria-selected="false">
                            <i class="fas fa-shield-alt me-2"></i>Bảo mật
                        </button>
                    </li>
                    <li class="nav-item" role="presentation">
                        <button class="nav-link" data-bs-toggle="tab" data-bs-target="#activity" type="button" role="tab" aria-selected="false">
                            <i class="fas fa-history me-2"></i>Hoạt Động
                        </button>
                    </li>
                </ul>

                <div class="tab-content" id="profileTabsContent">

                    <!-- Thông tin -->
                    <div id="info" class="tab-pane fade show active" role="tabpanel">
                        <div class="row">
                            <div class="col-md-6"><div class="info-item"><div class="info-label"><i class="fas fa-user me-2"></i>Họ và tên</div><div class="info-value"><?php echo htmlspecialchars($user['full_name']); ?></div></div></div>
                            <div class="col-md-6"><div class="info-item"><div class="info-label"><i class="fas fa-at me-2"></i>Tên đăng nhập</div><div class="info-value"><?php echo htmlspecialchars($user['username']); ?></div></div></div>
                            <div class="col-md-6"><div class="info-item"><div class="info-label"><i class="fas fa-envelope me-2"></i>Email</div><div class="info-value"><?php echo htmlspecialchars($user['email']); ?></div></div></div>
                            <div class="col-md-6">
                                <div class="info-item">
                                    <div class="info-label"><i class="fas fa-shield-alt me-2"></i>Vai trò</div>
                                    <div class="info-value">
                                        <?php if (!empty($user_roles)): ?>
                                            <div style="display:flex;flex-direction:column;gap:12px;">
                                                <?php foreach ($user_roles as $r): ?>
                                                    <div style="padding:12px;background:#f0f4ff;border-radius:8px;border-left:3px solid #667eea;">
                                                        <strong style="color:#2c3e50;font-size:0.95rem;"><i class="fas fa-badge me-1" style="color:#667eea;"></i><?php echo htmlspecialchars($r['display_name']); ?></strong>
                                                        <?php if (!empty($r['description'])): ?><br><small style="color:#666;margin-top:4px;display:block;"><?php echo htmlspecialchars($r['description']); ?></small><?php endif; ?>
                                                    </div>
                                                <?php endforeach; ?>
                                            </div>
                                        <?php else: ?><span class="text-muted">Không có vai trò</span><?php endif; ?>
                                    </div>
                                </div>
                            </div>
                            <div class="col-md-6"><div class="info-item"><div class="info-label"><i class="fas fa-calendar me-2"></i>Ngày tham gia</div><div class="info-value"><?php echo date('d/m/Y', strtotime($user['created_at'])); ?></div></div></div>
                        </div>
                    </div>

                    <!-- Quyền Hạn -->
                    <div id="permissions" class="tab-pane fade" role="tabpanel">
                        <div class="permissions-section">
                            <h5 class="mb-4"><i class="fas fa-lock me-2"></i>Quyền Hạn của Bạn</h5>
                            <?php if (!empty($user_permissions)):
                                $by_mod = [];
                                foreach ($user_permissions as $p) { $by_mod[$p['module'] ?? 'other'][] = $p; }
                            ?>
                                <div class="row">
                                    <?php foreach ($by_mod as $mod => $perms): ?>
                                        <div class="col-md-6 mb-4">
                                            <div class="permission-group">
                                                <h6 class="permission-module-title"><?php echo $module_names[$mod] ?? '🔧 ' . ucfirst($mod); ?></h6>
                                                <div class="permission-list">
                                                    <?php foreach ($perms as $p): ?>
                                                        <div class="permission-item">
                                                            <i class="fas fa-check-circle text-success me-2"></i>
                                                            <span>
                                                                <strong><?php echo htmlspecialchars($p['display_name'] ?? $p['name']); ?></strong>
                                                                <?php if (!empty($p['description'])): ?><br><small class="text-muted"><?php echo htmlspecialchars($p['description']); ?></small><?php endif; ?>
                                                            </span>
                                                        </div>
                                                    <?php endforeach; ?>
                                                </div>
                                            </div>
                                        </div>
                                    <?php endforeach; ?>
                                </div>
                            <?php else: ?>
                                <div class="alert alert-info"><i class="fas fa-info-circle me-2"></i>Bạn hiện không có quyền hạn nào. Vui lòng liên hệ quản trị viên.</div>
                            <?php endif; ?>
                        </div>
                    </div>

                    <!-- Chỉnh sửa -->
                    <div id="edit" class="tab-pane fade" role="tabpanel">
                        <form method="POST" action="">
                            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                            <div class="row">
                                <div class="col-md-6 mb-3"><label class="form-label">Họ và tên <span style="color:var(--danger-color);">*</span></label><input type="text" name="full_name" class="form-control" value="<?php echo htmlspecialchars($user['full_name']); ?>" required></div>
                                <div class="col-md-6 mb-3"><label class="form-label">Tên đăng nhập <span style="color:var(--danger-color);">*</span></label><input type="text" name="username" class="form-control" value="<?php echo htmlspecialchars($user['username']); ?>" required></div>
                                <div class="col-md-6 mb-3"><label class="form-label">Email <span style="color:var(--danger-color);">*</span></label><input type="email" name="email" class="form-control" value="<?php echo htmlspecialchars($user['email']); ?>" required></div>
                            </div>
                            <div class="text-end"><button type="submit" name="update_profile" class="btn-primary"><i class="fas fa-save me-2"></i>Lưu thay đổi</button></div>
                        </form>
                    </div>

                    <!-- Bảo mật -->
                    <div id="security" class="tab-pane fade" role="tabpanel">
                        <form method="POST" action="">
                            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                            <div class="row">
                                <div class="col-md-12 mb-3"><label class="form-label">Mật khẩu hiện tại <span style="color:var(--danger-color);">*</span></label><input type="password" name="current_password" class="form-control" required></div>
                                <div class="col-md-6 mb-3"><label class="form-label">Mật khẩu mới <span style="color:var(--danger-color);">*</span></label><input type="password" name="new_password" class="form-control" required></div>
                                <div class="col-md-6 mb-3"><label class="form-label">Xác nhận mật khẩu <span style="color:var(--danger-color);">*</span></label><input type="password" name="confirm_password" class="form-control" required></div>
                            </div>
                            <div class="text-end"><button type="submit" name="change_password" class="btn-primary"><i class="fas fa-shield-alt me-2"></i>Đổi mật khẩu</button></div>
                        </form>
                    </div>

                    <!-- Hoạt Động -->
                    <div id="activity" class="tab-pane fade" role="tabpanel">
                        <div class="activity-section">
                            <h5 class="mb-4"><i class="fas fa-history me-2"></i>Hoạt Động Gần Đây</h5>
                            <?php if (!empty($recent_activities)): ?>
                                <div class="activity-list">
                                    <?php foreach ($recent_activities as $act):
                                        $icon = 'fa-circle';
                                        if (strpos($act['action'], 'login')  !== false) $icon = 'fa-sign-in-alt text-success';
                                        elseif (strpos($act['action'], 'logout') !== false) $icon = 'fa-sign-out-alt text-warning';
                                        elseif (strpos($act['action'], 'create') !== false || strpos($act['action'], 'add') !== false) $icon = 'fa-plus-circle text-primary';
                                        elseif (strpos($act['action'], 'update') !== false) $icon = 'fa-edit text-info';
                                        elseif (strpos($act['action'], 'delete') !== false) $icon = 'fa-trash-alt text-danger';
                                    ?>
                                        <div class="activity-item">
                                            <div class="activity-icon"><i class="fas <?php echo $icon; ?>"></i></div>
                                            <div class="activity-content">
                                                <div class="activity-action">
                                                    <strong><?php echo htmlspecialchars(function_exists('translateAction') ? translateAction($act['action']) : ucfirst($act['action'])); ?></strong>
                                                    <?php if (!empty($act['module'])): ?>
                                                        <span class="badge bg-light text-dark ms-2"><?php echo htmlspecialchars(function_exists('translateModule') ? translateModule($act['module']) : $act['module']); ?></span>
                                                    <?php endif; ?>
                                                </div>
                                                <?php if (!empty($act['description'])): ?><div class="activity-description text-muted small"><?php echo htmlspecialchars($act['description']); ?></div><?php endif; ?>
                                                <div class="activity-meta text-muted small">
                                                    <i class="fas fa-clock me-1"></i><?php echo formatDate($act['created_at'], 'd/m/Y H:i'); ?>
                                                    <?php if (!empty($act['ip_address'])): ?><i class="fas fa-globe ms-2 me-1"></i><span class="text-monospace"><?php echo htmlspecialchars($act['ip_address']); ?></span><?php endif; ?>
                                                </div>
                                            </div>
                                        </div>
                                    <?php endforeach; ?>
                                </div>
                            <?php else: ?>
                                <div class="alert alert-info"><i class="fas fa-info-circle me-2"></i>Chưa có hoạt động nào được ghi lại.</div>
                            <?php endif; ?>
                        </div>
                    </div>

                </div><!-- /.tab-content -->
            </div><!-- /.profile-body -->
        </div><!-- /.profile-card -->
    </div><!-- /.main-content -->
</div><!-- /.layout-container -->

<!-- Modal: Avatar -->
<div class="modal fade" id="avatarModal" tabindex="-1">
    <div class="modal-dialog"><div class="modal-content">
        <div class="modal-header">
            <h5 class="modal-title"><i class="fas fa-image me-2"></i>Thay đổi ảnh đại diện</h5>
            <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
        </div>
        <div class="modal-body">
            <div class="upload-section">
                <label for="avatarUpload" class="upload-avatar-btn"><i class="fas fa-upload"></i> Tải ảnh lên</label>
                <input type="file" id="avatarUpload" accept="image/*" hidden>
                <small class="text-muted d-block mt-3">Tối đa 5MB · JPG, PNG, GIF, WEBP</small>
            </div>
            <div class="divider"><span>HOẶC CHỌN AVATAR MẶC ĐỊNH</span></div>
            <?php if (!empty($default_avatars)): ?>
                <div class="modal-avatar-grid" id="avatarPickerGrid">
                    <?php foreach ($default_avatars as $av): ?>
                        <div class="avatar-option" data-path="<?php echo htmlspecialchars($av); ?>">
                            <img src="<?php echo htmlspecialchars($av); ?>" alt="Avatar">
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php else: ?>
                <div class="empty-state"><i class="fas fa-image"></i><strong>Chưa có avatar mặc định</strong><p>Vui lòng thêm avatar trong mục quản lý</p></div>
            <?php endif; ?>
        </div>
    </div></div>
</div>

<!-- Modal: Quản lý Avatar Mặc Định -->
<div class="modal fade" id="manageDefaultsModal" tabindex="-1">
    <div class="modal-dialog modal-lg"><div class="modal-content">
        <div class="modal-header">
            <h5 class="modal-title"><i class="fas fa-images me-2"></i>Quản lý Avatar Mặc Định</h5>
            <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
        </div>
        <div class="modal-body">
            <div class="upload-section">
                <label for="defaultAvatarUpload" class="upload-avatar-btn"><i class="fas fa-plus"></i> Thêm avatar mặc định</label>
                <input type="file" id="defaultAvatarUpload" accept="image/*" hidden>
                <small class="text-muted d-block mt-3">Avatar này sẽ hiển thị cho tất cả người dùng</small>
            </div>
            <div class="divider"><span>DANH SÁCH AVATAR MẶC ĐỊNH</span></div>
            <div id="defaultAvatarsList" class="modal-avatar-grid">
                <?php if (!empty($default_avatars)): ?>
                    <?php foreach ($default_avatars as $av): ?>
                        <div class="avatar-option default-avatar-item">
                            <img src="<?php echo htmlspecialchars($av); ?>" alt="Avatar">
                            <button class="delete-default-avatar" data-path="<?php echo htmlspecialchars($av); ?>"><i class="fas fa-times"></i></button>
                        </div>
                    <?php endforeach; ?>
                <?php else: ?>
                    <div class="empty-state empty-avatar-state">
                        <div class="empty-icon"><i class="fas fa-user-circle"></i></div>
                        <h4>Chưa có avatar mặc định</h4>
                        <p>Hiện chưa có avatar nào.<br>Hãy thêm avatar để người dùng có thể lựa chọn.</p>
                    </div>
                <?php endif; ?>
            </div>
        </div>
    </div></div>
</div>

<script src="https://cdnjs.cloudflare.com/ajax/libs/bootstrap/5.3.0/js/bootstrap.bundle.min.js"></script>
<script>
const csrfToken = '<?php echo $_SESSION['csrf_token']; ?>';

function showAlert(type, msg) {
    var el = document.createElement('div');
    el.className = 'alert alert-' + type;
    el.innerHTML = '<i class="fas fa-' + (type === 'success' ? 'check-circle' : 'exclamation-circle') + '"></i> <span>' + msg + '</span>';
    document.getElementById('alertContainer').appendChild(el);
    setTimeout(function () { el.style.transition = 'opacity 0.5s'; el.style.opacity = '0'; setTimeout(function () { el.remove(); }, 500); }, 3000);
}

function postForm(url, fd, onOk, onErr) {
    fetch(url, { method: 'POST', body: fd })
        .then(function (r) { return r.json(); })
        .then(function (d) { d.success ? onOk(d) : onErr(d.message || 'Có lỗi xảy ra'); })
        .catch(function (e) { onErr('Lỗi kết nối: ' + e.message); });
}

document.addEventListener('DOMContentLoaded', function () {

    // Auto-hide alerts
    document.querySelectorAll('.auto-hide').forEach(function (el) {
        setTimeout(function () { el.style.transition = 'opacity 0.5s'; el.style.opacity = '0'; setTimeout(function () { el.remove(); }, 500); }, 3000);
    });

    // Mobile sidebar
    document.getElementById('mobileMenuToggle').addEventListener('click', function () {
        document.querySelector('.sidebar').classList.toggle('active');
    });

    // Modals
    document.getElementById('avatarEditBtn').addEventListener('click', function () { new bootstrap.Modal(document.getElementById('avatarModal')).show(); });
    document.getElementById('manageDefaultsBtn').addEventListener('click', function () { new bootstrap.Modal(document.getElementById('manageDefaultsModal')).show(); });

    // Upload avatar cá nhân
    document.getElementById('avatarUpload').addEventListener('change', function () {
        var file = this.files[0]; if (!file) return;
        var btn = document.querySelector('label[for="avatarUpload"]'), orig = btn.innerHTML;
        btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Đang tải...'; btn.style.pointerEvents = 'none';
        var fd = new FormData(); fd.append('avatar_upload', file); fd.append('csrf_token', csrfToken);
        postForm('profile.php', fd,
            function () { showAlert('success', 'Cập nhật avatar thành công!'); setTimeout(function () { location.reload(); }, 1500); },
            function (m) { showAlert('danger', m); btn.innerHTML = orig; btn.style.pointerEvents = 'auto'; }
        );
    });

    // Chọn avatar mặc định
    var pg = document.getElementById('avatarPickerGrid');
    if (pg) {
        pg.addEventListener('click', function (e) {
            var opt = e.target.closest('.avatar-option'); if (!opt || !opt.dataset.path) return;
            pg.querySelectorAll('.avatar-option').forEach(function (o) { o.style.opacity = '0.6'; o.style.pointerEvents = 'none'; });
            var fd = new FormData(); fd.append('select_default_avatar', '1'); fd.append('avatar_path', opt.dataset.path); fd.append('csrf_token', csrfToken);
            postForm('profile.php', fd,
                function () { showAlert('success', 'Cập nhật avatar thành công!'); setTimeout(function () { location.reload(); }, 1500); },
                function (m) { showAlert('danger', m); pg.querySelectorAll('.avatar-option').forEach(function (o) { o.style.opacity = '1'; o.style.pointerEvents = 'auto'; }); }
            );
        });
    }

    // Upload avatar mặc định
    document.getElementById('defaultAvatarUpload').addEventListener('change', function () {
        var file = this.files[0]; if (!file) return;
        var btn = document.querySelector('label[for="defaultAvatarUpload"]'), orig = btn.innerHTML;
        btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Đang tải...'; btn.style.pointerEvents = 'none';
        var fd = new FormData(); fd.append('default_avatar_upload', file); fd.append('csrf_token', csrfToken);
        postForm('manage_default_avatars.php', fd,
            function () { showAlert('success', 'Thêm avatar thành công!'); setTimeout(function () { location.reload(); }, 1500); },
            function (m) { showAlert('danger', m); btn.innerHTML = orig; btn.style.pointerEvents = 'auto'; }
        );
    });

    // Xóa avatar mặc định
    document.getElementById('defaultAvatarsList').addEventListener('click', function (e) {
        var btn = e.target.closest('.delete-default-avatar'); if (!btn || !btn.dataset.path) return;
        if (!confirm('Bạn có chắc muốn xóa avatar này?')) return;
        var orig = btn.innerHTML; btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i>'; btn.disabled = true;
        var fd = new FormData(); fd.append('delete_default_avatar', '1'); fd.append('avatar_path', btn.dataset.path); fd.append('csrf_token', csrfToken);
        postForm('manage_default_avatars.php', fd,
            function () {
                showAlert('success', 'Xóa avatar thành công!');
                var item = btn.closest('.avatar-option');
                item.style.transition = 'opacity 0.3s, transform 0.3s'; item.style.opacity = '0'; item.style.transform = 'scale(0.8)';
                setTimeout(function () {
                    item.remove();
                    if (!document.querySelectorAll('#defaultAvatarsList .avatar-option').length) {
                        document.getElementById('defaultAvatarsList').innerHTML = '<div class="empty-state empty-avatar-state"><div class="empty-icon"><i class="fas fa-user-circle"></i></div><h4>Chưa có avatar mặc định</h4><p>Hãy thêm avatar để người dùng có thể lựa chọn.</p></div>';
                    }
                }, 300);
            },
            function (m) { showAlert('danger', m); btn.innerHTML = orig; btn.disabled = false; }
        );
    });

});
</script>
</body>
</html>