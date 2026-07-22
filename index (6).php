<?php
require 'impersonation_banner.php';
require 'config.php';
require 'partials.php';
if (!isset($_SESSION['user_id'])) { header("Location: login.php"); exit; }

$user_id = intval($_SESSION['user_id']);
$q = $conn->prepare("SELECT role,username,avatar_path,is_verified FROM users WHERE id=?");
$q->bind_param("i",$user_id); $q->execute();
$me = $q->get_result()->fetch_assoc();
$is_admin   = $me['role']==='admin';
$my_user    = $me['username'];
$my_avatar  = $me['avatar_path'];
$my_initials= strtoupper(substr($my_user,0,2));

// ══════════════════════════════════════════════════════════════
// CSRF PROTECTION
// Generates a cryptographically random token per session and
// validates it on every state-changing POST request.
// Prevents cross-site request forgery attacks.
// ══════════════════════════════════════════════════════════════
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrf_token = $_SESSION['csrf_token'];

/**
 * Validates the CSRF token from a POST request.
 * Call before processing any form submission.
 * Dies with 403 if the token is missing or does not match.
 */
function verify_csrf(): void {
    $submitted = $_POST['csrf_token'] ?? '';
    $expected  = $_SESSION['csrf_token'] ?? '';
    if (!$expected || !hash_equals($expected, $submitted)) {
        http_response_code(403);
        exit('Invalid or missing security token. Please go back and try again.');
    }
}

// ══════════════════════════════════════════════════════════════
// SECURE UPLOAD HELPER
// Validates, sanitises, and stores uploaded images.
// Replaces the two inline upload blocks (post + story).
//
// Protections applied:
//   1. Server-side file size limit (10 MB)
//   2. MIME type checked via finfo (not trusting browser headers)
//   3. Extension whitelist — only jpeg/png/gif/webp allowed
//   4. Double-extension attack prevention (e.g. shell.php.jpg)
//   5. Cryptographically random filename (random_bytes)
//   6. Directory permission 0755 (not world-writable 0777)
//   7. EXIF metadata stripped on JPEG images via imagecreatefromjpeg
//   8. Re-saves image through GD to ensure it is a valid image
//      (rejects files that are valid image headers but contain PHP code)
// ══════════════════════════════════════════════════════════════
function secure_image_upload(string $file_key, string $upload_dir): ?string {

    // ── 1. Basic upload error check ──────────────────────────
    if (!isset($_FILES[$file_key]) || $_FILES[$file_key]['error'] !== UPLOAD_ERR_OK) {
        return null;
    }

    $tmp  = $_FILES[$file_key]['tmp_name'];
    $size = $_FILES[$file_key]['size'];

    // ── 2. File size limit (10 MB) ───────────────────────────
    $max_bytes = 10 * 1024 * 1024; // 10 MB
    if ($size > $max_bytes) {
        return null; // silently skip; caller can add user-facing error if needed
    }

    // ── 3. MIME type via finfo (ignores what browser reports) ─
    $finfo     = new finfo(FILEINFO_MIME_TYPE);
    $mime      = $finfo->file($tmp);
    $mime_map  = [
        'image/jpeg' => 'jpg',
        'image/png'  => 'png',
        'image/gif'  => 'gif',
        'image/webp' => 'webp',
    ];
    if (!array_key_exists($mime, $mime_map)) {
        return null; // not a recognised image MIME type
    }

    // ── 4. Extension whitelist (prevent double-extension attack) ─
    $original_name = $_FILES[$file_key]['name'];
    $parts         = explode('.', strtolower($original_name));
    // Reject if ANY part of the filename is a dangerous extension
    $dangerous = ['php','php3','php4','php5','phtml','phar','asp','aspx','jsp','cgi','pl','py','rb','sh','exe'];
    foreach ($parts as $part) {
        if (in_array($part, $dangerous, true)) {
            return null;
        }
    }

    // ── 5. Re-save through GD (strips EXIF + validates image) ─
    switch ($mime) {
        case 'image/jpeg':
            $img = @imagecreatefromjpeg($tmp);
            break;
        case 'image/png':
            $img = @imagecreatefrompng($tmp);
            break;
        case 'image/gif':
            $img = @imagecreatefromgif($tmp);
            break;
        case 'image/webp':
            $img = @imagecreatefromwebp($tmp);
            break;
        default:
            return null;
    }
    if (!$img) {
        return null; // GD could not parse — not a real image
    }

    // ── 6. Create target directory (0755, not 0777) ───────────
    if (!is_dir($upload_dir)) {
        mkdir($upload_dir, 0755, true);
    }

    // ── 7. Cryptographically random filename ──────────────────
    $ext      = $mime_map[$mime];
    $filename = bin2hex(random_bytes(16)) . '.' . $ext;
    $target   = rtrim($upload_dir, '/') . '/' . $filename;

    // ── 8. Write the re-encoded image ─────────────────────────
    $saved = false;
    switch ($mime) {
        case 'image/jpeg':
            $saved = imagejpeg($img, $target, 85); // quality 85 — good balance
            break;
        case 'image/png':
            imagesavealpha($img, true);
            $saved = imagepng($img, $target, 7);   // compression 7
            break;
        case 'image/gif':
            $saved = imagegif($img, $target);
            break;
        case 'image/webp':
            $saved = imagewebp($img, $target, 85);
            break;
    }
    imagedestroy($img);

    if (!$saved) {
        return null;
    }

    return $target;
}

// Post submission
if (isset($_POST['submit_post'])) {
    // ── CSRF check ────────────────────────────────────────────
    verify_csrf();

    // ── Input validation ──────────────────────────────────────
    $content    = trim($_POST['content'] ?? '');
    $content    = mb_substr($content, 0, 50000); // enforce server-side length limit

    // ── Secure image upload ───────────────────────────────────
    $image_path = secure_image_upload('post_image', 'uploads/');

    if (!empty($content) || $image_path !== null) {
        $status = $is_admin ? 'approved' : 'pending';
        $s = $conn->prepare("INSERT INTO posts (user_id,content,image_path,status) VALUES (?,?,?,?)");
        $s->bind_param("isss", $user_id, $content, $image_path, $status);
        $s->execute();
        header("Location: index.php");
        exit;
    }
}

// Story submission
if (isset($_POST['submit_story'])) {
    // ── CSRF check ────────────────────────────────────────────
    verify_csrf();

    // ── Input validation ──────────────────────────────────────
    $story_text = trim($_POST['story_text'] ?? '');
    $story_text = mb_substr($story_text, 0, 200); // enforce server-side length limit

    // Whitelist story background colours to prevent arbitrary CSS injection
    $allowed_story_bgs = ['#6366F1','#EC4899','#F59E0B','#10B981','#EF4444','#8B5CF6','#0EA5E9','#1f2937'];
    $story_bg_raw      = $_POST['story_bg'] ?? '#6366F1';
    $story_bg          = in_array($story_bg_raw, $allowed_story_bgs, true) ? $story_bg_raw : '#6366F1';

    // ── Secure image upload ───────────────────────────────────
    $story_image = secure_image_upload('story_image', 'uploads/stories/');

    if (!empty($story_text) || $story_image !== null) {
        $expires_at = date('Y-m-d H:i:s', strtotime('+24 hours'));
        $s = $conn->prepare("INSERT INTO stories (user_id,text,image_path,bg_color,expires_at) VALUES (?,?,?,?,?)");
        $s->bind_param("issss", $user_id, $story_text, $story_image, $story_bg, $expires_at);
        $s->execute();
        header("Location: index.php");
        exit;
    }
}

// Unread counts
$notif_count = $conn->query("SELECT COUNT(*) as c FROM notifications WHERE user_id=$user_id AND is_read=0")->fetch_assoc()['c'];
$msg_count   = $conn->query("SELECT COUNT(*) as c FROM messages WHERE receiver_id=$user_id AND is_read=0")->fetch_assoc()['c'];

// Profile card stats
$my_post_count = $conn->query("SELECT COUNT(*) as c FROM posts WHERE user_id=$user_id AND status='approved'")->fetch_assoc()['c'];
$my_followers  = $conn->query("SELECT COUNT(*) as c FROM follows WHERE following_id=$user_id")->fetch_assoc()['c'];
$my_following  = $conn->query("SELECT COUNT(*) as c FROM follows WHERE follower_id=$user_id")->fetch_assoc()['c'];

// Stories (active, last 24h, people I follow + myself)
$stories_raw = $conn->query("
    SELECT s.*, u.username, u.avatar_path, u.is_verified,
           (SELECT COUNT(*) FROM story_views sv WHERE sv.story_id=s.id) as view_count,
           (SELECT COUNT(*) FROM story_views sv2 WHERE sv2.story_id=s.id AND sv2.user_id=$user_id) as i_viewed
    FROM stories s
    JOIN users u ON u.id=s.user_id
    WHERE s.expires_at > NOW()
      AND (s.user_id=$user_id OR s.user_id IN (SELECT following_id FROM follows WHERE follower_id=$user_id))
    ORDER BY s.user_id = $user_id DESC, s.created_at DESC
");

// Group stories by user
$stories_by_user = [];
while($st=$stories_raw->fetch_assoc()){
    $uid=$st['user_id'];
    if(!isset($stories_by_user[$uid])) $stories_by_user[$uid]=['user'=>$st,'items'=>[],'all_viewed'=>true];
    $stories_by_user[$uid]['items'][]=$st;
    if(!$st['i_viewed']) $stories_by_user[$uid]['all_viewed']=false;
}

// Feed filter + search
$filter = in_array($_GET['filter'] ?? 'latest', ['latest','following','popular']) ? $_GET['filter'] : 'latest';
$q_search = trim($_GET['q'] ?? '');
$PAGE_SIZE = 8;
$feed = build_feed_query($conn, $user_id, $filter, $q_search, $PAGE_SIZE, 0);
$ctx = ['user_id'=>$user_id, 'my_avatar'=>$my_avatar, 'my_initials'=>$my_initials];

// Suggestions
$suggestions = $conn->query("
    SELECT id, username, avatar_path, is_verified FROM users
    WHERE id != $user_id
      AND id NOT IN (SELECT following_id FROM follows WHERE follower_id=$user_id)
    ORDER BY RAND() LIMIT 4
");
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AIVerse</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
*,*::before,*::after{margin:0;padding:0;box-sizing:border-box}
:root{
  --brand:#6366F1;--brand-l:#EEF2FF;--brand-d:#4F46E5;
  --green:#10B981;--red:#EF4444;--amber:#F59E0B;
  --bg:#F4F6FB;--surface:#fff;--border:#E5E7EB;
  --t1:#111827;--t2:#6B7280;--t3:#9CA3AF;
  --r8:8px;--r12:12px;--r16:16px;
  --sh1:0 1px 3px rgba(0,0,0,.06);--sh2:0 4px 14px rgba(0,0,0,.08);
}
[data-theme="dark"]{
  --bg:#0F1115;--surface:#1A1D24;--border:#2A2E37;
  --t1:#F3F4F6;--t2:#9CA3AF;--t3:#6B7280;
  --brand-l:#1E1B3A;
  --sh1:0 1px 3px rgba(0,0,0,.3);--sh2:0 4px 14px rgba(0,0,0,.4);
}
body{font-family:'Inter',sans-serif;background:var(--bg);color:var(--t1);min-height:100vh;transition:background .2s,color .2s}

/* ═══ HEADER ═══ */
.hdr{position:fixed;top:0;left:0;right:0;z-index:300;height:60px;background:var(--surface);border-bottom:1px solid var(--border);display:flex;align-items:center;padding:0 20px;gap:12px;box-shadow:var(--sh1)}
.hdr-logo{font-size:20px;font-weight:700;color:var(--brand);letter-spacing:-.5px;flex-shrink:0;text-decoration:none}
.hdr-search{flex:1;max-width:320px;position:relative}
.hdr-search input{width:100%;height:36px;padding:0 12px 0 36px;border:1px solid var(--border);border-radius:99px;background:var(--bg);font-family:inherit;font-size:13px;outline:none;transition:.2s;color:var(--t1)}
.hdr-search input:focus{border-color:var(--brand);box-shadow:0 0 0 3px rgba(99,102,241,.1)}
.hdr-search svg{position:absolute;left:11px;top:50%;transform:translateY(-50%);color:var(--t3);pointer-events:none}
.hdr-right{margin-left:auto;display:flex;align-items:center;gap:6px}
.hdr-btn{height:36px;padding:0 14px;display:flex;align-items:center;gap:6px;border:1px solid var(--border);border-radius:var(--r8);background:var(--surface);font-family:inherit;font-size:13px;font-weight:500;color:var(--t2);cursor:pointer;text-decoration:none;transition:.15s;position:relative}
.hdr-btn:hover{border-color:var(--brand);color:var(--brand)}
.hdr-btn.admin-btn{background:var(--brand-l);border-color:transparent;color:var(--brand-d)}
.hdr-icon{width:36px;padding:0;justify-content:center}
.badge{position:absolute;top:-4px;right:-4px;min-width:17px;height:17px;background:var(--red);color:#fff;font-size:10px;font-weight:700;border-radius:99px;display:flex;align-items:center;justify-content:center;border:2px solid var(--surface);padding:0 3px}
.avatar-hdr{width:36px;height:36px;border-radius:50%;background:linear-gradient(135deg,#6366F1,#8B5CF6);display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;color:#fff;flex-shrink:0;cursor:pointer;text-decoration:none;overflow:hidden}

/* ═══ LAYOUT ═══ */
.layout{max-width:1080px;margin:0 auto;padding:76px 16px 40px;display:grid;grid-template-columns:230px 1fr 268px;gap:22px}

/* ═══ LEFT SIDEBAR ═══ */
.sidebar-l{position:sticky;top:72px;height:fit-content}
.profile-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--r16);overflow:hidden;box-shadow:var(--sh1)}
.prof-banner{height:60px;background:linear-gradient(135deg,#6366F1,#8B5CF6,#EC4899)}
.prof-body{padding:0 16px 16px}
.prof-av{width:50px;height:50px;border-radius:50%;background:linear-gradient(135deg,#6366F1,#8B5CF6);border:3px solid var(--surface);display:flex;align-items:center;justify-content:center;font-size:15px;font-weight:700;color:#fff;margin-top:-25px;margin-bottom:10px;overflow:hidden;text-decoration:none}
.prof-name-row{display:flex;align-items:center;gap:5px}
.prof-name{font-size:14px;font-weight:700}
.prof-handle{font-size:12px;color:var(--t3);margin-top:1px}
.prof-divider{height:1px;background:var(--border);margin:12px 0}
.prof-stats{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;text-align:center}
.pstat-num{font-size:16px;font-weight:700;display:block;cursor:pointer}
.pstat-num:hover{color:var(--brand)}
.pstat-lbl{font-size:10px;color:var(--t3);text-transform:uppercase;letter-spacing:.4px}

.sidenav{margin-top:14px}
.sidenav a{display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:var(--r8);text-decoration:none;font-size:13px;font-weight:500;color:var(--t2);transition:.15s;margin-bottom:2px;position:relative}
.sidenav a:hover,.sidenav a.active{background:var(--brand-l);color:var(--brand)}
.sidenav .nav-badge{margin-left:auto;min-width:18px;height:18px;background:var(--red);color:#fff;font-size:10px;font-weight:700;border-radius:99px;display:flex;align-items:center;justify-content:center;padding:0 4px}
.theme-toggle-row{display:flex;align-items:center;justify-content:space-between;padding:9px 12px;font-size:13px;color:var(--t2)}
.theme-switch{width:36px;height:20px;border-radius:99px;background:var(--border);position:relative;cursor:pointer;border:none;flex-shrink:0}
.theme-switch::after{content:'';position:absolute;top:2px;left:2px;width:16px;height:16px;border-radius:50%;background:#fff;transition:.2s}
.theme-switch.on{background:var(--brand)}
.theme-switch.on::after{left:18px}

/* ═══ VERIFIED BADGE ═══ */
.verified{display:inline-flex;align-items:center;justify-content:center;width:15px;height:15px;background:var(--brand);border-radius:50%;flex-shrink:0}
.verified svg{width:9px;height:9px;fill:#fff}
.verified-lg{width:18px;height:18px}
.verified-lg svg{width:11px;height:11px}

/* ═══ STORIES ═══ */
.stories-bar{background:var(--surface);border:1px solid var(--border);border-radius:var(--r16);padding:14px 16px;margin-bottom:18px;box-shadow:var(--sh1);overflow:hidden}
.stories-scroll{display:flex;gap:10px;overflow-x:auto;padding-bottom:4px;scrollbar-width:none}
.stories-scroll::-webkit-scrollbar{display:none}
.story-item{display:flex;flex-direction:column;align-items:center;gap:6px;cursor:pointer;flex-shrink:0;width:70px}
.story-ring{width:58px;height:58px;border-radius:50%;padding:2px;background:conic-gradient(#6366F1,#8B5CF6,#EC4899,#F59E0B,#6366F1);position:relative}
.story-ring.viewed{background:var(--border)}
.story-ring.mine{background:none;border:2px dashed var(--brand)}
.story-av{width:100%;height:100%;border-radius:50%;border:2.5px solid var(--surface);overflow:hidden;background:linear-gradient(135deg,#6366F1,#8B5CF6);display:flex;align-items:center;justify-content:center;font-size:14px;font-weight:700;color:#fff}
.story-av img{width:100%;height:100%;object-fit:cover;border-radius:50%}
.story-add{position:absolute;bottom:-2px;right:-2px;width:22px;height:22px;background:var(--brand);border-radius:50%;border:2px solid var(--surface);display:flex;align-items:center;justify-content:center;color:#fff;font-size:16px;font-weight:400;line-height:1}
.story-name{font-size:11px;font-weight:500;color:var(--t2);text-align:center;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;width:100%}

/* ═══ STORY VIEWER MODAL ═══ */
.story-modal{display:none;position:fixed;inset:0;z-index:800;background:rgba(0,0,0,.92);align-items:center;justify-content:center}
.story-modal.open{display:flex}
.story-viewer{width:380px;max-width:95vw;border-radius:16px;overflow:hidden;position:relative;background:#000;aspect-ratio:9/16;max-height:90vh}
.story-slide{width:100%;height:100%;display:none;flex-direction:column;position:relative}
.story-slide.active{display:flex}
.story-slide-bg{position:absolute;inset:0;background-size:cover;background-position:center}
.story-slide-text{position:absolute;bottom:60px;left:0;right:0;text-align:center;padding:0 20px;color:#fff;font-size:20px;font-weight:700;text-shadow:0 2px 8px rgba(0,0,0,.7)}
.story-slide img.story-full-img{width:100%;height:100%;object-fit:cover;display:block}
.story-bar-top{position:absolute;top:0;left:0;right:0;z-index:10;padding:10px 12px 0}
.story-progress-bars{display:flex;gap:4px;margin-bottom:8px}
.story-pb{flex:1;height:3px;background:rgba(255,255,255,.35);border-radius:99px;overflow:hidden}
.story-pb-fill{height:100%;background:#fff;border-radius:99px;transition:width .1s linear}
.story-info{display:flex;align-items:center;gap:8px}
.story-info-av{width:34px;height:34px;border-radius:50%;overflow:hidden;border:2px solid rgba(255,255,255,.5)}
.story-info-av img{width:100%;height:100%;object-fit:cover}
.story-info-name{color:#fff;font-size:13px;font-weight:600;text-shadow:0 1px 4px rgba(0,0,0,.5)}
.story-info-time{color:rgba(255,255,255,.7);font-size:11px}
.story-info-views{margin-left:auto;color:rgba(255,255,255,.8);font-size:12px;display:flex;align-items:center;gap:4px}
.story-close{background:rgba(0,0,0,.5);border:none;color:#fff;border-radius:50%;width:30px;height:30px;font-size:20px;cursor:pointer;display:flex;align-items:center;justify-content:center;margin-left:6px}
.story-nav-btn{position:absolute;top:50%;transform:translateY(-50%);background:rgba(255,255,255,.15);border:none;color:#fff;width:36px;height:64px;border-radius:8px;font-size:22px;cursor:pointer;z-index:10;display:flex;align-items:center;justify-content:center;backdrop-filter:blur(4px)}
.story-nav-btn.prev{left:8px}
.story-nav-btn.next{right:8px}
/* Story bottom actions */
.story-bottom{position:absolute;bottom:0;left:0;right:0;z-index:10;padding:12px 14px;background:linear-gradient(transparent,rgba(0,0,0,.6))}
.story-react-row{display:flex;gap:8px;align-items:center}
.story-react-btn{background:rgba(255,255,255,.15);border:none;color:#fff;border-radius:99px;padding:6px 14px;font-family:inherit;font-size:13px;cursor:pointer;display:flex;align-items:center;gap:6px;backdrop-filter:blur(4px)}
.story-react-btn:hover{background:rgba(255,255,255,.28)}
.story-reply-inp{flex:1;height:36px;border-radius:99px;border:1.5px solid rgba(255,255,255,.4);background:rgba(255,255,255,.1);color:#fff;padding:0 14px;font-family:inherit;font-size:13px;outline:none;backdrop-filter:blur(4px)}
.story-reply-inp::placeholder{color:rgba(255,255,255,.6)}
.story-reply-inp:focus{border-color:#fff}
.story-share-btn{background:rgba(255,255,255,.15);border:none;color:#fff;width:36px;height:36px;border-radius:50%;cursor:pointer;display:flex;align-items:center;justify-content:center;backdrop-filter:blur(4px)}
.story-share-btn:hover{background:rgba(255,255,255,.28)}
/* Story react emoji row */
.story-emojis{display:flex;gap:6px;margin-bottom:8px}
.story-emoji-btn{background:rgba(255,255,255,.12);border:none;font-size:20px;width:40px;height:40px;border-radius:50%;cursor:pointer;display:flex;align-items:center;justify-content:center;backdrop-filter:blur(4px);transition:.15s}
.story-emoji-btn:hover{transform:scale(1.2);background:rgba(255,255,255,.25)}
/* Story creator modal */
.story-create-modal{display:none;position:fixed;inset:0;z-index:900;background:rgba(0,0,0,.7);align-items:center;justify-content:center}
.story-create-modal.open{display:flex}
.story-create-box{width:420px;max-width:95vw;background:var(--surface);border-radius:20px;overflow:hidden}
.story-create-hdr{display:flex;align-items:center;padding:18px 20px;border-bottom:1px solid var(--border);font-size:16px;font-weight:700}
.story-create-hdr button{margin-left:auto;background:none;border:none;font-size:22px;cursor:pointer;color:var(--t2)}
.story-create-preview{height:200px;position:relative;background:var(--bg);display:flex;align-items:center;justify-content:center}
.story-create-preview img{width:100%;height:100%;object-fit:cover}
.story-text-overlay{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;padding:20px;font-size:22px;font-weight:700;color:#fff;text-align:center;text-shadow:0 2px 8px rgba(0,0,0,.5);word-break:break-word;pointer-events:none}
.story-create-body{padding:20px}
.story-bg-row{display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap}
.story-bg-swatch{width:32px;height:32px;border-radius:50%;cursor:pointer;border:2.5px solid transparent;transition:.15s}
.story-bg-swatch.active,.story-bg-swatch:hover{transform:scale(1.18);border-color:var(--t1)}
.story-txt-input{width:100%;padding:10px 14px;border:1px solid var(--border);border-radius:var(--r12);font-family:inherit;font-size:14px;resize:none;height:80px;outline:none;background:var(--bg);color:var(--t1);margin-bottom:12px}
.story-txt-input:focus{border-color:var(--brand);background:var(--surface)}
.story-create-btns{display:flex;gap:10px}
.btn-story-img{flex:1;height:38px;border:1.5px solid var(--border);border-radius:var(--r8);background:none;font-family:inherit;font-size:13px;font-weight:500;color:var(--t2);cursor:pointer;display:flex;align-items:center;justify-content:center;gap:6px}
.btn-story-img:hover{border-color:var(--brand);color:var(--brand)}
.btn-post-story{flex:1;height:38px;background:var(--brand);color:#fff;border:none;border-radius:var(--r8);font-family:inherit;font-size:13px;font-weight:600;cursor:pointer}
.btn-post-story:hover{background:var(--brand-d)}

/* ═══ FEED ═══ */
.feed{min-width:0}

/* FILTER TABS */
.filter-tabs{display:flex;gap:4px;background:var(--surface);border:1px solid var(--border);border-radius:var(--r12);padding:4px;margin-bottom:14px;box-shadow:var(--sh1)}
.filter-tabs a{flex:1;text-align:center;padding:8px;border-radius:var(--r8);text-decoration:none;font-size:13px;font-weight:600;color:var(--t2);transition:.15s}
.filter-tabs a.active{background:var(--brand);color:#fff}
.filter-tabs a:not(.active):hover{background:var(--bg)}
.search-active{font-size:12.5px;color:var(--t2);margin-bottom:12px;display:flex;align-items:center;gap:8px}
.search-active a{color:var(--brand);text-decoration:none;font-weight:600}

/* COMPOSER */
.composer{background:var(--surface);border:1px solid var(--border);border-radius:var(--r16);padding:16px;margin-bottom:18px;box-shadow:var(--sh1)}
.comp-row{display:flex;gap:12px;align-items:flex-start}
.comp-av{width:38px;height:38px;border-radius:50%;background:linear-gradient(135deg,#6366F1,#8B5CF6);display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;color:#fff;flex-shrink:0;overflow:hidden}
.comp-input{flex:1}
.comp-input textarea{width:100%;height:88px;padding:11px 13px;border:1px solid var(--border);border-radius:var(--r12);font-family:inherit;font-size:14px;color:var(--t1);resize:none;outline:none;background:var(--bg);transition:.2s}
.comp-input textarea:focus{border-color:var(--brand);background:var(--surface);box-shadow:0 0 0 3px rgba(99,102,241,.1)}
.char-count{font-size:11px;color:var(--t3);text-align:right;margin-top:4px}
.char-count.warn{color:var(--amber)}
.char-count.over{color:var(--red)}
.comp-bottom{display:flex;justify-content:space-between;align-items:center;margin-top:10px;padding-top:10px;border-top:1px solid var(--border);position:relative}
.comp-tools{display:flex;gap:2px}
.tool-btn{display:flex;align-items:center;gap:5px;padding:6px 9px;border:none;background:none;font-family:inherit;font-size:12px;font-weight:500;color:var(--t2);cursor:pointer;border-radius:var(--r8);transition:.15s}
.tool-btn:hover{background:var(--bg);color:var(--brand)}
input[type=file]{display:none}
.btn-post{height:34px;padding:0 20px;background:var(--brand);color:#fff;border:none;border-radius:99px;font-family:inherit;font-size:13px;font-weight:600;cursor:pointer;transition:.2s}
.btn-post:hover{background:var(--brand-d)}
.btn-post:active{transform:scale(.97)}
#preview-container{display:none;margin-top:10px;border-radius:var(--r12);overflow:hidden;position:relative}
#preview-img{width:100%;max-height:260px;object-fit:cover;display:block}
#remove-img{position:absolute;top:8px;right:8px;background:rgba(0,0,0,.55);color:#fff;border:none;border-radius:50%;width:28px;height:28px;cursor:pointer;font-size:17px;display:flex;align-items:center;justify-content:center}
#remove-img:hover{background:rgba(0,0,0,.8)}
.emoji-pop{display:none;position:absolute;bottom:44px;left:0;background:var(--surface);border:1px solid var(--border);border-radius:var(--r12);box-shadow:var(--sh2);padding:8px;grid-template-columns:repeat(8,1fr);gap:2px;z-index:20;width:260px}
.emoji-pop.open{display:grid}
.emoji-pop button{border:none;background:none;font-size:18px;padding:5px;cursor:pointer;border-radius:6px}
.emoji-pop button:hover{background:var(--bg)}

/* ═══ POST CARD ═══ */
.post-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--r16);margin-bottom:14px;box-shadow:var(--sh1);overflow:hidden;transition:.2s}
.post-card:hover{box-shadow:var(--sh2)}
.repost-tag{font-size:11.5px;font-weight:600;color:var(--t3);padding:10px 14px 0;display:flex;align-items:center;gap:6px}
.post-head{display:flex;align-items:center;gap:11px;padding:14px 14px 10px}
.p-av{width:42px;height:42px;border-radius:50%;background:linear-gradient(135deg,#6366F1,#8B5CF6);display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:700;color:#fff;flex-shrink:0;text-decoration:none;overflow:hidden}
.p-av.sp-av{background:linear-gradient(135deg,#F59E0B,#EF4444)}
.p-name-row{display:flex;align-items:center;gap:5px}
.p-name{font-size:14px;font-weight:600;text-decoration:none;color:var(--t1)}
.p-name:hover{color:var(--brand)}
.p-time{font-size:12px;color:var(--t3);margin-top:1px}
.sp-tag{margin-left:8px;background:#FFFBEB;color:var(--amber);font-size:10px;font-weight:700;padding:2px 8px;border-radius:99px;vertical-align:middle}
.follow-pill{margin-left:auto;height:28px;padding:0 14px;background:var(--brand-l);color:var(--brand-d);border:none;border-radius:99px;font-family:inherit;font-size:12px;font-weight:600;cursor:pointer;transition:.15s}
.follow-pill:hover{background:#DDD6FE}
.follow-pill.following{background:var(--bg);color:var(--t2)}
.follow-pill.following:hover{background:#fee2e2;color:var(--red)}
.post-body{padding:0 14px 12px;font-size:14px;line-height:1.65;color:var(--t1)}
.post-img{width:100%;max-height:420px;object-fit:cover;display:block;cursor:pointer}

/* 3-dot menu */
.post-menu{position:relative;margin-left:8px}
.menu-dots{border:none;background:none;font-size:18px;color:var(--t3);cursor:pointer;width:28px;height:28px;border-radius:50%;line-height:1}
.menu-dots:hover{background:var(--bg);color:var(--t1)}
.menu-drop{display:none;position:absolute;right:0;top:32px;background:var(--surface);border:1px solid var(--border);border-radius:var(--r8);box-shadow:var(--sh2);overflow:hidden;z-index:30;min-width:130px}
.menu-drop.open{display:block}
.menu-drop button{display:block;width:100%;text-align:left;padding:9px 12px;border:none;background:none;font-family:inherit;font-size:12.5px;color:var(--t1);cursor:pointer;display:flex;align-items:center;gap:8px}
.menu-drop button:hover{background:var(--bg)}
.menu-drop .danger{color:var(--red)}
.menu-sep{height:1px;background:var(--border);margin:3px 0}

/* ═══ REACTION SYSTEM ═══ */
.react-picker-wrap{position:relative}
.react-picker{display:none;position:absolute;bottom:40px;left:-8px;background:var(--surface);border:1px solid var(--border);border-radius:99px;box-shadow:var(--sh2);padding:6px 10px;display:none;align-items:center;gap:4px;z-index:25;white-space:nowrap}
.react-picker.open{display:flex}
.react-btn-emoji{border:none;background:none;font-size:22px;cursor:pointer;padding:2px 3px;border-radius:8px;line-height:1;transition:transform .15s}
.react-btn-emoji:hover{transform:scale(1.3)}
.react-summary{display:flex;align-items:center;gap:4px;font-size:12px;color:var(--t2);cursor:pointer;user-select:none}
.react-summary:hover{color:var(--brand)}
.react-bubbles{display:flex;margin-right:4px}
.react-bubble{font-size:14px;width:20px;text-align:center}

/* INTERACTION BAR */
.interact-bar{display:flex;align-items:center;padding:8px 14px;border-top:1px solid var(--border);gap:4px}
.interact-stat{font-size:12px;color:var(--t3);margin-right:auto}
.interact-stat span{margin-right:10px;cursor:pointer}
.interact-stat span:hover{color:var(--brand);text-decoration:underline}
.iact-btn{display:flex;align-items:center;gap:5px;padding:6px 12px;border:none;background:none;font-family:inherit;font-size:13px;font-weight:500;color:var(--t2);cursor:pointer;border-radius:var(--r8);transition:.15s}
.iact-btn:hover{background:var(--bg);color:var(--brand)}
.iact-btn.liked{color:var(--red)}
.iact-btn.liked:hover{background:#fee2e2}
.iact-btn svg{transition:transform .15s}
.iact-btn.pulse svg{animation:pulse .35s ease}
@keyframes pulse{0%{transform:scale(1)}40%{transform:scale(1.35)}100%{transform:scale(1)}}

/* ═══ COMMENTS ═══ */
.comments-wrap{padding:0 14px 14px;display:none}
.comments-wrap.open{display:block}
.comment-list{margin-bottom:10px;max-height:340px;overflow-y:auto}
.cmt-empty{font-size:12.5px;color:var(--t3);text-align:center;padding:14px 6px}
.cmt-item{display:flex;gap:8px;margin-bottom:8px}
.cmt-av{width:30px;height:30px;border-radius:50%;background:linear-gradient(135deg,#6366F1,#8B5CF6);display:flex;align-items:center;justify-content:center;font-size:10px;font-weight:700;color:#fff;flex-shrink:0;overflow:hidden}
.cmt-bubble{background:var(--bg);padding:7px 11px;border-radius:0 var(--r12) var(--r12) var(--r12);font-size:13px}
.cmt-author-row{display:flex;align-items:center;gap:4px}
.cmt-author{font-weight:600;font-size:12px;color:var(--t1);margin-bottom:2px}
.cmt-edited{font-weight:400;color:var(--t3);font-size:10.5px}
.cmt-text{color:var(--t1);line-height:1.5}
.cmt-actions{display:flex;gap:10px;margin:3px 2px 0}
.cmt-act{border:none;background:none;font-family:inherit;font-size:11px;font-weight:600;color:var(--t3);cursor:pointer;padding:1px}
.cmt-act:hover{color:var(--brand)}
.cmt-act.liked{color:var(--red)}
.reply-row{margin-top:6px}
.reply-list{margin-top:6px;padding-left:14px;border-left:2px solid var(--border)}
.cmt-row{display:flex;gap:8px;align-items:center}
.cmt-input{flex:1;height:36px;padding:0 12px;border:1px solid var(--border);border-radius:99px;font-family:inherit;font-size:13px;outline:none;background:var(--bg);transition:.2s;color:var(--t1)}
.cmt-input:focus{border-color:var(--brand);background:var(--surface)}
.cmt-send{height:36px;width:36px;border-radius:50%;background:var(--brand);color:#fff;border:none;cursor:pointer;display:flex;align-items:center;justify-content:center;transition:.15s;flex-shrink:0}
.cmt-send:hover{background:var(--brand-d)}
/* Comment view modal */
.cmt-modal{display:none;position:fixed;inset:0;z-index:700;background:rgba(0,0,0,.6);align-items:center;justify-content:center}
.cmt-modal.open{display:flex}
.cmt-modal-box{width:580px;max-width:95vw;max-height:85vh;background:var(--surface);border-radius:20px;overflow:hidden;display:flex;flex-direction:column}
.cmt-modal-hdr{display:flex;align-items:center;padding:16px 20px;border-bottom:1px solid var(--border);font-size:15px;font-weight:700}
.cmt-modal-hdr button{margin-left:auto;background:none;border:none;font-size:22px;cursor:pointer;color:var(--t2)}
.cmt-modal-body{flex:1;overflow-y:auto;padding:16px 20px}
.cmt-modal-footer{padding:14px 20px;border-top:1px solid var(--border)}

/* ═══ LIKED LIST MODAL ═══ */
.generic-modal{display:none;position:fixed;inset:0;z-index:700;background:rgba(0,0,0,.55);align-items:center;justify-content:center}
.generic-modal.open{display:flex}
.generic-modal-box{width:440px;max-width:95vw;max-height:82vh;background:var(--surface);border-radius:20px;overflow:hidden;display:flex;flex-direction:column}
.generic-modal-hdr{display:flex;align-items:center;padding:16px 20px;border-bottom:1px solid var(--border);font-size:15px;font-weight:700;gap:8px}
.generic-modal-hdr button{margin-left:auto;background:none;border:none;font-size:22px;cursor:pointer;color:var(--t2)}
.generic-modal-tabs{display:flex;border-bottom:1px solid var(--border);padding:0 16px}
.generic-modal-tab{padding:10px 16px;font-size:13px;font-weight:600;color:var(--t2);cursor:pointer;border-bottom:2px solid transparent;background:none;border-top:none;border-left:none;border-right:none;font-family:inherit}
.generic-modal-tab.active{color:var(--brand);border-bottom-color:var(--brand)}
.generic-modal-body{flex:1;overflow-y:auto;padding:12px 16px}
.user-list-item{display:flex;align-items:center;gap:12px;padding:8px 0;border-bottom:1px solid var(--border)}
.user-list-item:last-child{border-bottom:none}
.user-list-av{width:40px;height:40px;border-radius:50%;background:linear-gradient(135deg,#6366F1,#8B5CF6);overflow:hidden;display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:700;color:#fff;flex-shrink:0;text-decoration:none}
.user-list-info{flex:1}
.user-list-name{font-size:13px;font-weight:600;color:var(--t1);text-decoration:none;display:flex;align-items:center;gap:4px}
.user-list-name:hover{color:var(--brand)}
.user-list-sub{font-size:12px;color:var(--t3)}
.user-list-btn{height:28px;padding:0 14px;background:var(--brand-l);color:var(--brand-d);border:none;border-radius:99px;font-family:inherit;font-size:12px;font-weight:600;cursor:pointer}
.user-list-btn:hover{background:#DDD6FE}

/* RIGHT SIDEBAR */
.sidebar-r{position:sticky;top:72px;height:fit-content}
.widget{background:var(--surface);border:1px solid var(--border);border-radius:var(--r16);padding:16px;box-shadow:var(--sh1);margin-bottom:14px}
.widget-title{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.7px;color:var(--t3);margin-bottom:14px}
.sug-item{display:flex;align-items:center;gap:10px;padding:6px 0}
.sug-av{width:36px;height:36px;border-radius:50%;background:linear-gradient(135deg,#6366F1,#8B5CF6);display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:700;color:#fff;flex-shrink:0;overflow:hidden;text-decoration:none}
.sug-info{flex:1;min-width:0}
.sug-name{font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:flex;align-items:center;gap:4px}
.sug-sub{font-size:11px;color:var(--t3)}
.btn-follow-sm{height:26px;padding:0 12px;background:var(--brand-l);color:var(--brand-d);border:none;border-radius:99px;font-family:inherit;font-size:11px;font-weight:700;cursor:pointer;transition:.15s;white-space:nowrap}
.btn-follow-sm:hover{background:#DDD6FE}

/* AVATAR IMAGES */
.avatar-hdr img,.prof-av img,.comp-av img,.p-av img,.cmt-av img,.sug-av img,.user-list-av img{width:100%;height:100%;object-fit:cover;border-radius:50%;display:block}

/* EMPTY / LOADING */
.empty-state{text-align:center;padding:60px 20px;color:var(--t3)}
.empty-state svg{opacity:.4;margin-bottom:12px}
.empty-state h3{font-size:15px;font-weight:600;color:var(--t2);margin-bottom:4px}
.feed-loader{display:none;justify-content:center;padding:18px}
.feed-loader.show{display:flex}
.spinner{width:22px;height:22px;border:3px solid var(--border);border-top-color:var(--brand);border-radius:50%;animation:spin .7s linear infinite}
.mini-spinner{width:16px;height:16px;border:2px solid var(--border);border-top-color:var(--brand);border-radius:50%;animation:spin .7s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.feed-end{text-align:center;font-size:12px;color:var(--t3);padding:16px}

/* LIGHTBOX */
.lightbox{display:none;position:fixed;inset:0;background:rgba(0,0,0,.85);z-index:999;align-items:center;justify-content:center;padding:30px}
.lightbox.open{display:flex}
.lightbox img{max-width:100%;max-height:100%;border-radius:8px}
.lightbox-close{position:absolute;top:20px;right:24px;background:none;border:none;color:#fff;font-size:30px;cursor:pointer}

/* TOAST */
.toast{position:fixed;bottom:24px;left:50%;transform:translateX(-50%);z-index:9999;background:#1f2937;color:#fff;padding:10px 18px;border-radius:var(--r12);font-size:13px;font-weight:500;display:flex;align-items:center;gap:8px;box-shadow:0 4px 20px rgba(0,0,0,.2);opacity:0;transition:opacity .3s;pointer-events:none}
.toast.show{opacity:1}

/* RESPONSIVE */
@media(max-width:1000px){.layout{grid-template-columns:200px 1fr}.sidebar-r{display:none}}
@media(max-width:680px){.layout{grid-template-columns:1fr;padding:68px 10px 32px}.sidebar-l{display:none}.hdr-search{display:none}}
</style>
</head>
<body>

<!-- HEADER -->
<header class="hdr">
  <a href="index.php" class="hdr-logo">AIVerse</a>
  <form class="hdr-search" method="GET" action="index.php">
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg>
    <input type="text" name="q" placeholder="Search..." value="<?=htmlspecialchars($q_search)?>">
  </form>
  <div class="hdr-right">
    <?php if($is_admin):?>
    <a href="admin.php" class="hdr-btn admin-btn">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>
      Admin
    </a>
    <?php endif;?>
    <a href="messages.php" class="hdr-btn hdr-icon">
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
      <?php if($msg_count>0):?><span class="badge"><?= $msg_count?></span><?php endif;?>
    </a>
    <a href="notifications.php" class="hdr-btn hdr-icon">
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>
      <?php if($notif_count>0):?><span class="badge"><?= $notif_count?></span><?php endif;?>
    </a>
    <a href="profile.php?id=<?=$user_id?>" class="avatar-hdr"><?=avatar_content($my_avatar,$my_initials)?></a>
  </div>
</header>

<div class="layout">
<!-- LEFT -->
<aside class="sidebar-l">
  <div class="profile-card">
    <div class="prof-banner"></div>
    <div class="prof-body">
      <a href="profile.php?id=<?=$user_id?>" class="prof-av"><?=avatar_content($my_avatar,$my_initials)?></a>
      <div class="prof-name-row">
        <div class="prof-name"><?=htmlspecialchars($my_user)?></div>
        <?php if(!empty($me['is_verified'])):?>
        <span class="verified verified-lg" title="Verified">
          <svg viewBox="0 0 24 24"><path d="M9 12l2 2 4-4M21 12c0 4.97-4.03 9-9 9S3 16.97 3 12 7.03 3 12 3s9 4.03 9 9z"/></svg>
        </span>
        <?php endif;?>
      </div>
      <div class="prof-handle">@<?=strtolower(htmlspecialchars($my_user))?></div>
      <div class="prof-divider"></div>
      <div class="prof-stats">
        <div><span class="pstat-num"><?=$my_post_count?></span><span class="pstat-lbl">Posts</span></div>
        <div><span class="pstat-num" onclick="openFollowModal(<?=$user_id?>,'followers')"><?=$my_followers?></span><span class="pstat-lbl">Followers</span></div>
        <div><span class="pstat-num" onclick="openFollowModal(<?=$user_id?>,'following')"><?=$my_following?></span><span class="pstat-lbl">Following</span></div>
      </div>
    </div>
  </div>
  <nav class="sidenav">
    <a href="index.php" class="<?=$filter==='latest'&&!$q_search?'active':''?>">
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m3 9 9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg>Home</a>
    <a href="profile.php?id=<?=$user_id?>">
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>Profile</a>
    <a href="messages.php">
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
      Messages
      <?php if($msg_count>0):?><span class="nav-badge"><?=$msg_count?></span><?php endif;?>
    </a>
    <a href="notifications.php">
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>
      Notifications
      <?php if($notif_count>0):?><span class="nav-badge"><?=$notif_count?></span><?php endif;?>
    </a>
    <?php if($is_admin):?>
    <a href="admin.php">
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>Admin Panel</a>
    <?php endif;?>
    <div class="theme-toggle-row">
      <span>Dark mode</span>
      <button type="button" class="theme-switch" id="themeSwitch" onclick="toggleTheme()"></button>
    </div>
    <a href="logout.php">
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg>Log Out</a>
  </nav>
</aside>

<!-- FEED -->
<main class="feed">

  <!-- ════ STORIES ════ -->
  <div class="stories-bar">
    <div class="stories-scroll">
      <!-- Add Story -->
      <div class="story-item" onclick="openStoryCreate()">
        <div class="story-ring mine">
          <div class="story-av" style="background:var(--brand-l);">
            <?=avatar_content($my_avatar,$my_initials)?>
            <div class="story-add">+</div>
          </div>
        </div>
        <span class="story-name">Your Story</span>
      </div>
      <!-- Stories by users -->
      <?php foreach($stories_by_user as $uid=>$sg):
        $su = $sg['user'];
        $si = strtoupper(substr($su['username'],0,2));
        $viewed_class = $sg['all_viewed'] ? 'viewed' : '';
        $is_mine = ($uid==$user_id);
      ?>
      <?php if(!$is_mine):?>
      <div class="story-item" onclick="openStoryViewer(<?=$uid?>)">
        <div class="story-ring <?=$viewed_class?>">
          <div class="story-av">
            <?=avatar_content($su['avatar_path'],$si)?>
          </div>
        </div>
        <span class="story-name"><?=htmlspecialchars($su['username'])?></span>
      </div>
      <?php endif;?>
      <?php endforeach;?>
    </div>
  </div>

  <!-- COMPOSER -->
  <div class="composer">
    <form method="POST" enctype="multipart/form-data" id="postForm">
      <input type="hidden" name="csrf_token" value="<?=htmlspecialchars($csrf_token)?>">
      <div class="comp-row">
        <div class="comp-av"><?=avatar_content($my_avatar,$my_initials)?></div>
        <div class="comp-input">
          <textarea name="content" id="postContent" maxlength="50000" placeholder="What's on your mind, <?=htmlspecialchars($my_user)?>?"></textarea>
          <div class="char-count" id="charCount">0 /50000</div>
          <div id="preview-container"><img id="preview-img" src=""><button type="button" id="remove-img">×</button></div>
        </div>
      </div>
      <div class="comp-bottom">
        <div class="comp-tools">
          <label class="tool-btn">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>
            Photo
            <input type="file" name="post_image" accept="image/*" id="fileInput">
          </label>
          <button type="button" class="tool-btn" onclick="toggleEmoji()">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" y1="9" x2="9.01" y2="9"/><line x1="15" y1="9" x2="15.01" y2="9"/></svg>
            Emoji
          </button>
          <div class="emoji-pop" id="emojiPop"></div>
        </div>
        <button type="submit" name="submit_post" class="btn-post">Post</button>
      </div>
    </form>
  </div>

  <!-- FILTER TABS -->
  <div class="filter-tabs">
    <a href="?filter=latest<?=$q_search?'&q='.urlencode($q_search):''?>" class="<?=$filter==='latest'?'active':''?>">Latest</a>
    <a href="?filter=following<?=$q_search?'&q='.urlencode($q_search):''?>" class="<?=$filter==='following'?'active':''?>">Following</a>
    <a href="?filter=popular<?=$q_search?'&q='.urlencode($q_search):''?>" class="<?=$filter==='popular'?'active':''?>">Popular</a>
  </div>
  <?php if($q_search):?>
  <div class="search-active">Results for "<?=htmlspecialchars($q_search)?>" <a href="?filter=<?=$filter?>">Clear</a></div>
  <?php endif;?>

  <!-- POSTS -->
  <div id="feedList">
  <?php if($feed->num_rows>0): while($p=$feed->fetch_assoc()): ?>
    <?= render_post_card($p, $conn, $ctx) ?>
  <?php endwhile; else:?>
  <div class="empty-state">
    <svg width="52" height="52" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
    <h3>No posts yet</h3>
    <p>Be the first to share something!</p>
  </div>
  <?php endif;?>
  </div>
  <div class="feed-loader" id="feedLoader"><div class="spinner"></div></div>
  <div class="feed-end" id="feedEnd" style="display:none">You're all caught up ✨</div>
</main>

<!-- RIGHT -->
<aside class="sidebar-r">
  <div class="widget">
    <div class="widget-title">Who to Follow</div>
    <?php while($s=$suggestions->fetch_assoc()):$si=strtoupper(substr($s['username'],0,2));?>
    <div class="sug-item">
      <a href="profile.php?id=<?=$s['id']?>" class="sug-av"><?=avatar_content($s['avatar_path'],$si)?></a>
      <div class="sug-info">
        <div class="sug-name">
          <?=htmlspecialchars($s['username'])?>
          <?php if(!empty($s['is_verified'])):?>
          <span class="verified" title="Verified"><svg viewBox="0 0 24 24"><path d="M9 12l2 2 4-4M21 12c0 4.97-4.03 9-9 9S3 16.97 3 12 7.03 3 12 3s9 4.03 9 9z"/></svg></span>
          <?php endif;?>
        </div>
        <div class="sug-sub">AIVerse member</div>
      </div>
      <button type="button" class="btn-follow-sm" onclick="doFollow(this,<?=$s['id']?>)">Follow</button>
    </div>
    <?php endwhile;?>
  </div>
  <div style="font-size:11px;color:var(--t3);padding:0 4px;line-height:1.8">
    &copy; <?=date('Y')?> AIVerse &middot; <a href="privacy.php" style="color:var(--t3)">Privacy</a> &middot; <a href="terms.php" style="color:var(--t3)">Terms</a>
  </div>
</aside>
</div>

<!-- ══════════════════════════════════════════ -->
<!-- STORY CREATE MODAL -->
<div class="story-create-modal" id="storyCreateModal" onclick="if(event.target===this)closeStoryCreate()">
  <div class="story-create-box">
    <div class="story-create-hdr">
      Create Story
      <button onclick="closeStoryCreate()">×</button>
    </div>
    <form method="POST" enctype="multipart/form-data" id="storyForm">
      <input type="hidden" name="csrf_token" value="<?=htmlspecialchars($csrf_token)?>">
      <div class="story-create-preview" id="storyPreview" style="background:linear-gradient(135deg,#6366F1,#8B5CF6)">
        <img id="storyPrevImg" src="" style="display:none;width:100%;height:100%;object-fit:cover;position:absolute;inset:0">
        <div class="story-text-overlay" id="storyTextOverlay"></div>
      </div>
      <div class="story-create-body">
        <div style="font-size:12px;color:var(--t3);margin-bottom:6px;font-weight:600">Background</div>
        <div class="story-bg-row" id="storyBgRow">
          <?php foreach(['#6366F1','#EC4899','#F59E0B','#10B981','#EF4444','#8B5CF6','#0EA5E9','#1f2937'] as $i=>$bg):?>
          <div class="story-bg-swatch <?=$i===0?'active':''?>" style="background:<?=$bg?>" data-bg="<?=$bg?>" onclick="setStoryBg('<?=$bg?>')"></div>
          <?php endforeach;?>
        </div>
        <textarea name="story_text" id="storyText" class="story-txt-input" placeholder="Write something on your story..." maxlength="200" oninput="document.getElementById('storyTextOverlay').textContent=this.value"></textarea>
        <input type="hidden" name="story_bg" id="storyBgInput" value="#6366F1">
        <input type="file" name="story_image" id="storyImgInput" accept="image/*">
        <div class="story-create-btns">
          <button type="button" class="btn-story-img" onclick="document.getElementById('storyImgInput').click()">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>
            Add Photo
          </button>
          <button type="submit" name="submit_story" class="btn-post-story">Share Story</button>
        </div>
      </div>
    </form>
  </div>
</div>

<!-- STORY VIEWER MODAL -->
<div class="story-modal" id="storyModal" onclick="if(event.target===this)closeStory()">
  <button class="story-nav-btn prev" onclick="storyNav(-1)">&#8249;</button>
  <div class="story-viewer" id="storyViewer">
    <div class="story-bar-top" id="storyBarTop"></div>
    <div id="storySlides"></div>
    <div class="story-bottom" id="storyBottom"></div>
  </div>
  <button class="story-nav-btn next" onclick="storyNav(1)">&#8250;</button>
</div>

<!-- LIKED LIST MODAL -->
<div class="generic-modal" id="likedModal" onclick="if(event.target===this)this.classList.remove('open')">
  <div class="generic-modal-box">
    <div class="generic-modal-hdr">
      <svg width="17" height="17" viewBox="0 0 24 24" fill="var(--red)" stroke="none"><path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78L12 21.23l8.84-8.84a5.5 5.5 0 0 0 0-7.78z"/></svg>
      People who reacted
      <button onclick="document.getElementById('likedModal').classList.remove('open')">×</button>
    </div>
    <div class="generic-modal-body" id="likedList"><div style="text-align:center;padding:30px"><div class="mini-spinner" style="margin:0 auto"></div></div></div>
  </div>
</div>

<!-- FOLLOWER/FOLLOWING MODAL -->
<div class="generic-modal" id="followModal" onclick="if(event.target===this)this.classList.remove('open')">
  <div class="generic-modal-box">
    <div class="generic-modal-hdr" id="followModalHdr">
      Connections
      <button onclick="document.getElementById('followModal').classList.remove('open')">×</button>
    </div>
    <div class="generic-modal-tabs" id="followModalTabs">
      <button class="generic-modal-tab active" onclick="switchFollowTab('followers')">Followers</button>
      <button class="generic-modal-tab" onclick="switchFollowTab('following')">Following</button>
    </div>
    <div class="generic-modal-body" id="followList"><div style="text-align:center;padding:30px"><div class="mini-spinner" style="margin:0 auto"></div></div></div>
  </div>
</div>

<!-- COMMENT VIEW MODAL -->
<div class="cmt-modal" id="cmtModal" onclick="if(event.target===this)this.classList.remove('open')">
  <div class="cmt-modal-box">
    <div class="generic-modal-hdr">
      Comments
      <button onclick="document.getElementById('cmtModal').classList.remove('open')">×</button>
    </div>
    <div class="generic-modal-body" id="cmtModalBody"></div>
    <div class="cmt-modal-footer" id="cmtModalFooter"></div>
  </div>
</div>

<!-- LIGHTBOX -->
<div class="lightbox" id="lightbox" onclick="if(event.target===this)closeLightbox()">
  <button class="lightbox-close" onclick="closeLightbox()">&times;</button>
  <img id="lightboxImg" src="">
</div>

<!-- TOAST -->
<div class="toast" id="toast"></div>

<script>
const CURRENT_FILTER = <?= json_encode($filter) ?>;
const CURRENT_Q = <?= json_encode($q_search) ?>;
const PAGE_SIZE = <?= $PAGE_SIZE ?>;
const MY_USER_ID = <?= $user_id ?>;
const STORIES_DATA = <?= json_encode(array_values($stories_by_user)) ?>;

// ── TOAST ──
function showToast(msg, dur=2200) {
  const t = document.getElementById('toast');
  t.textContent = msg; t.classList.add('show');
  setTimeout(()=>t.classList.remove('show'), dur);
}

// ── DARK MODE ──
function applyTheme(dark){
  document.documentElement.setAttribute('data-theme', dark?'dark':'light');
  document.getElementById('themeSwitch').classList.toggle('on', dark);
  localStorage.setItem('aiverse_theme', dark?'dark':'light');
}
function toggleTheme(){ applyTheme(document.documentElement.getAttribute('data-theme')!=='dark'); }
applyTheme(localStorage.getItem('aiverse_theme')==='dark');

// ── CHAR COUNTER + DRAFT AUTOSAVE ──
const postContent = document.getElementById('postContent');
const charCount = document.getElementById('charCount');
function updateCharCount(){
  const len = postContent.value.length;
  charCount.textContent = len+' / 50000';
  charCount.classList.toggle('warn', len>400 && len<=500);
  charCount.classList.toggle('over', len>500);
}
const draft = localStorage.getItem('aiverse_draft');
if (draft) { postContent.value = draft; updateCharCount(); }
postContent.addEventListener('input', ()=>{
  updateCharCount();
  localStorage.setItem('aiverse_draft', postContent.value);
});
document.getElementById('postForm').addEventListener('submit', ()=> localStorage.removeItem('aiverse_draft'));

// ── EMOJI PICKER ──
const EMOJIS = ['😀','😂','😍','😎','🥳','😢','😡','👍','👏','🙏','🔥','💯','❤️','🎉','🤔','😴','🙌','✨','😅','🤝'];
const emojiPop = document.getElementById('emojiPop');
emojiPop.innerHTML = EMOJIS.map(e=>`<button type="button" onclick="insertEmoji('${e}')">${e}</button>`).join('');
function toggleEmoji(){ emojiPop.classList.toggle('open'); }
function insertEmoji(e){
  postContent.value += e;
  updateCharCount();
  localStorage.setItem('aiverse_draft', postContent.value);
  postContent.focus();
}
document.addEventListener('click', ev=>{
  if(!emojiPop.contains(ev.target) && !ev.target.closest('.tool-btn')) emojiPop.classList.remove('open');
});

// ── IMAGE PREVIEW ──
const fileInput=document.getElementById('fileInput'),
      prevCon=document.getElementById('preview-container'),
      prevImg=document.getElementById('preview-img'),
      removeBtn=document.getElementById('remove-img');
function handleFile(file){
  if(!file.type.startsWith('image/')) return;
  const dt=new DataTransfer(); dt.items.add(file); fileInput.files=dt.files;
  const r=new FileReader(); r.onload=e=>{prevImg.src=e.target.result;prevCon.style.display='block'}; r.readAsDataURL(file);
}
fileInput.addEventListener('change',e=>{if(e.target.files[0])handleFile(e.target.files[0])});
document.addEventListener('paste',e=>{
  const items=(e.clipboardData||e.originalEvent.clipboardData).items;
  for(let k in items)if(items[k].kind==='file'){handleFile(items[k].getAsFile());e.preventDefault();}
});
removeBtn.addEventListener('click',()=>{fileInput.value='';prevCon.style.display='none';prevImg.src='';});

// ── LIGHTBOX ──
function openLightbox(src){ document.getElementById('lightboxImg').src=src; document.getElementById('lightbox').classList.add('open'); }
function closeLightbox(){ document.getElementById('lightbox').classList.remove('open'); }

// ── 3-DOT MENU ──
function toggleMenu(btn){
  document.querySelectorAll('.menu-drop.open').forEach(m=>{ if(m!==btn.nextElementSibling) m.classList.remove('open'); });
  btn.nextElementSibling.classList.toggle('open');
}
document.addEventListener('click', ev=>{
  if(!ev.target.closest('.post-menu')) document.querySelectorAll('.menu-drop.open').forEach(m=>m.classList.remove('open'));
});

// ── REACTIONS ──
const REACTIONS = ['👍','❤️','😂','😮','😢','😡'];
let reactHideTimer = null;
function showReactPicker(btn) {
  clearTimeout(reactHideTimer);
  const wrap = btn.closest('.react-picker-wrap');
  document.querySelectorAll('.react-picker.open').forEach(p=>{ if(p!==wrap.querySelector('.react-picker')) p.classList.remove('open'); });
  wrap.querySelector('.react-picker').classList.add('open');
}
function hideReactPicker(btn) {
  const wrap = btn.closest('.react-picker-wrap');
  reactHideTimer = setTimeout(()=>{ wrap.querySelector('.react-picker').classList.remove('open'); }, 400);
}
async function doReact(btn, postId, emoji) {
  document.querySelectorAll('.react-picker.open').forEach(p=>p.classList.remove('open'));
  const fd=new FormData(); fd.append('action','react'); fd.append('post_id',postId); fd.append('emoji',emoji);
  const res=await fetch('actions.php',{method:'POST',body:fd});
  const d=await res.json();
  // Update summary bubble
  const sumEl = document.getElementById('react-sum-'+postId);
  if(sumEl) {
    if(d.total>0){
      const top = d.top_emojis||[];
      sumEl.innerHTML = top.slice(0,3).map(e=>`<span class="react-bubble">${e}</span>`).join('')+' <span>'+d.total+'</span>';
    } else {
      sumEl.innerHTML = '';
    }
  }
  // Update main react btn appearance
  const mainBtn = document.getElementById('react-main-'+postId);
  if(mainBtn){
    if(d.my_react){
      mainBtn.innerHTML = `<span style="font-size:16px">${d.my_react}</span> ${d.my_react==='👍'?'Like':d.my_react==='❤️'?'Love':d.my_react==='😂'?'Haha':d.my_react==='😮'?'Wow':d.my_react==='😢'?'Sad':'Angry'}`;
      mainBtn.style.color='var(--brand)';
    } else {
      mainBtn.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 9V5a3 3 0 0 0-3-3l-4 9v11h11.28a2 2 0 0 0 2-1.7l1.38-9a2 2 0 0 0-2-2.3zM7 22H4a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2h3"/></svg>Like`;
      mainBtn.style.color='';
    }
  }
}
async function quickLike(btn, postId){
  await doReact(btn, postId, '👍');
}

// ── OPEN LIKED LIST ──
async function openLikedList(postId){
  document.getElementById('likedModal').classList.add('open');
  document.getElementById('likedList').innerHTML='<div style="text-align:center;padding:30px"><div class="mini-spinner" style="margin:0 auto"></div></div>';
  const res=await fetch('actions.php?action=get_reactions&post_id='+postId);
  const d=await res.json();
  if(!d.reactions||d.reactions.length===0){ document.getElementById('likedList').innerHTML='<div style="text-align:center;padding:30px;color:var(--t3)">No reactions yet</div>'; return; }
  document.getElementById('likedList').innerHTML = d.reactions.map(r=>`
    <div class="user-list-item">
      <a href="profile.php?id=${r.id}" class="user-list-av">${r.avatar_path?`<img src="${r.avatar_path}" alt="">`:(r.username||'?').substring(0,2).toUpperCase()}</a>
      <div class="user-list-info">
        <a href="profile.php?id=${r.id}" class="user-list-name">${r.username||'User'}${r.is_verified?'<span class="verified"><svg viewBox="0 0 24 24"><path d="M9 12l2 2 4-4M21 12c0 4.97-4.03 9-9 9S3 16.97 3 12 7.03 3 12 3s9 4.03 9 9z"/></svg></span>':''}</a>
        <div class="user-list-sub">${r.emoji||'👍'}</div>
      </div>
      ${r.id!=MY_USER_ID?`<button class="user-list-btn" onclick="doFollow(this,${r.id})">Follow</button>`:''}
    </div>`).join('');
}

// ── REPOST ──
async function doRepost(btn, postId){
  btn.disabled=true;
  const fd=new FormData(); fd.append('action','repost'); fd.append('post_id',postId);
  const res=await fetch('actions.php',{method:'POST',body:fd});
  const d=await res.json();
  btn.classList.toggle('liked', d.reposted);
  showToast(d.reposted ? '🔁 Reposted!' : 'Repost removed');
  btn.disabled=false;
}

// ── BOOKMARK ──
async function doBookmark(btn, postId){
  btn.disabled=true;
  const fd=new FormData(); fd.append('action','bookmark'); fd.append('post_id',postId);
  const res=await fetch('actions.php',{method:'POST',body:fd});
  const d=await res.json();
  btn.classList.toggle('liked', d.bookmarked);
  btn.querySelector('svg').setAttribute('fill', d.bookmarked?'currentColor':'none');
  showToast(d.bookmarked ? '🔖 Saved' : 'Removed from saved');
  btn.disabled=false;
}

// ── REPORT POST ──
async function reportPost(postId){
  const reason = prompt('Report reason (optional):','');
  if (reason === null) return;
  const fd=new FormData(); fd.append('action','report_post'); fd.append('post_id',postId); fd.append('reason',reason);
  await fetch('actions.php',{method:'POST',body:fd});
  showToast('🚩 Reported. Thanks!');
}

// ── EDIT / DELETE POST ──
async function editPost(postId){
  const el = document.getElementById('post-body-'+postId);
  const current = el ? el.innerText : '';
  const val = prompt('Edit post:', current);
  if (val === null || val.trim() === '') return;
  const fd=new FormData(); fd.append('action','edit_post'); fd.append('post_id',postId); fd.append('content',val);
  const res = await fetch('actions.php',{method:'POST',body:fd});
  const d = await res.json();
  if (d.error) { showToast('Edit failed'); return; }
  if (el) el.innerHTML = d.content;
  showToast('Post updated');
}
async function deletePost(postId){
  if (!confirm('Delete this post?')) return;
  const fd=new FormData(); fd.append('action','delete_post'); fd.append('post_id',postId);
  const res = await fetch('actions.php',{method:'POST',body:fd});
  const d = await res.json();
  if (d.error) { showToast('Delete failed'); return; }
  document.querySelector(`.post-card[data-post="${postId}"]`)?.remove();
  showToast('Post deleted');
}

// ── COMMENT TOGGLE (inline) ──
function toggleComments(postId){
  const wrap=document.getElementById('cmts-'+postId);
  if(!wrap) return;
  const isOpen = wrap.classList.contains('open');
  wrap.classList.toggle('open', !isOpen);
  wrap.style.display = isOpen ? 'none' : 'block';
  if(!isOpen){ const inp=document.getElementById('cmt-inp-'+postId); if(inp) inp.focus(); }
}

// ── OPEN FULL COMMENT MODAL ──
async function openCmtModal(postId){
  const modal = document.getElementById('cmtModal');
  modal.classList.add('open');
  document.getElementById('cmtModalBody').innerHTML='<div style="text-align:center;padding:40px"><div class="mini-spinner" style="margin:0 auto"></div></div>';
  document.getElementById('cmtModalFooter').innerHTML='';
  const res=await fetch('actions.php?action=get_comments&post_id='+postId);
  const d=await res.json();
  if(!d.comments){ document.getElementById('cmtModalBody').innerHTML='<div class="cmt-empty">No comments yet</div>'; }
  else {
    document.getElementById('cmtModalBody').innerHTML = d.comments.map(c=>buildCmtHtml(c,postId,true)).join('');
  }
  document.getElementById('cmtModalFooter').innerHTML=`
    <div class="cmt-row">
      <div class="comp-av" style="width:34px;height:34px"><?=avatar_content($my_avatar,$my_initials)?></div>
      <input class="cmt-input" type="text" placeholder="Write a comment…" id="modal-cmt-inp-${postId}" onkeydown="if(event.key==='Enter')sendModalComment(${postId})">
      <button class="cmt-send" onclick="sendModalComment(${postId})"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg></button>
    </div>`;
  document.getElementById('modal-cmt-inp-'+postId)?.focus();
}
function buildCmtHtml(c, postId, inModal){
  const av = c.avatar_path?`<img src="${c.avatar_path}" alt="">`:c.username.substring(0,2).toUpperCase();
  const verBadge = c.is_verified?'<span class="verified"><svg viewBox="0 0 24 24"><path d="M9 12l2 2 4-4M21 12c0 4.97-4.03 9-9 9S3 16.97 3 12 7.03 3 12 3s9 4.03 9 9z"/></svg></span>':'';
  return `<div class="cmt-item" id="cmt-${c.id}">
    <div class="cmt-av">${av}</div>
    <div style="flex:1">
      <div class="cmt-bubble">
        <div class="cmt-author-row"><span class="cmt-author">${c.username}</span>${verBadge}</div>
        <div class="cmt-text" id="cmt-text-${c.id}">${c.content}</div>
      </div>
      <div class="cmt-actions">
        <button type="button" class="cmt-act" onclick="commentLike(this,${c.id})">Like${c.like_count>0?' ('+c.like_count+')':''}</button>
        <button type="button" class="cmt-act" onclick="toggleReply(${c.id})">Reply</button>
        <button type="button" class="cmt-act" onclick="editComment(${c.id})">Edit</button>
        <button type="button" class="cmt-act" onclick="deleteComment(${c.id},${postId})">Delete</button>
        <span style="font-size:10px;color:var(--t3);margin-left:4px">${c.created_at||''}</span>
      </div>
      <div class="reply-row" id="reply-row-${c.id}" style="display:none">
        <div class="cmt-row"><input class="cmt-input reply-input" type="text" placeholder="Write a reply…" id="reply-inp-${c.id}" onkeydown="if(event.key==='Enter')sendComment(${postId},${c.id},${inModal?1:0})">
        </div>
      </div>
      ${(c.replies||[]).length>0?`<div class="reply-list">${(c.replies||[]).map(r=>buildCmtHtml(r,postId,inModal)).join('')}</div>`:'<div class="reply-list" id="rlist-'+c.id+'"></div>'}
    </div>
  </div>`;
}
async function sendModalComment(postId, parentId){
  const input = parentId ? document.getElementById('reply-inp-'+parentId) : document.getElementById('modal-cmt-inp-'+postId);
  if(!input) return;
  const text = input.value.trim(); if(!text) return;
  input.value='';
  const fd=new FormData(); fd.append('action','comment'); fd.append('post_id',postId); fd.append('content',text);
  if(parentId) fd.append('parent_id',parentId);
  const res=await fetch('actions.php',{method:'POST',body:fd});
  const d=await res.json();
  if(d.error){showToast('Error posting comment');return;}
  const html=buildCmtHtml({id:d.id,username:d.username,avatar_path:d.avatar_path,content:d.content,like_count:0,replies:[]},postId,true);
  if(parentId){
    let list=document.getElementById('rlist-'+parentId);
    if(!list){list=document.createElement('div');list.className='reply-list';list.id='rlist-'+parentId;document.querySelector('#cmt-'+parentId+' .reply-row').insertAdjacentElement('afterend',list);}
    list.insertAdjacentHTML('beforeend',html);
    document.getElementById('reply-row-'+parentId).style.display='none';
  } else {
    const body=document.getElementById('cmtModalBody');
    const empty=body.querySelector('.cmt-empty'); if(empty)empty.remove();
    body.insertAdjacentHTML('beforeend',html);
    body.scrollTop=body.scrollHeight;
  }
  document.getElementById('cc-'+postId).textContent=d.count+' comments';
}

// ── SEND COMMENT (inline) ──
async function sendComment(postId, parentId, inModal){
  if(inModal) { sendModalComment(postId, parentId); return; }
  const input = parentId ? document.getElementById('reply-inp-'+parentId) : document.getElementById('cmt-inp-'+postId);
  const text = input ? input.value.trim() : '';
  if (!text) return; input.value='';
  const fd=new FormData(); fd.append('action','comment'); fd.append('post_id',postId); fd.append('content',text);
  if(parentId) fd.append('parent_id',parentId);
  const res=await fetch('actions.php',{method:'POST',body:fd});
  const d=await res.json();
  if(d.error){showToast('Error posting comment');return;}
  const html=buildCmtHtml({id:d.id,username:d.username,avatar_path:d.avatar_path,content:d.content,like_count:0,replies:[]},postId,false);
  if(parentId){
    let list=document.getElementById('rlist-'+parentId)||document.querySelector('#cmt-'+parentId+' .reply-list');
    if(!list){list=document.createElement('div');list.className='reply-list';document.getElementById('cmt-'+parentId)?.appendChild(list);}
    list.insertAdjacentHTML('beforeend',html);
    document.getElementById('reply-row-'+parentId).style.display='none';
  } else {
    const list=document.getElementById('cmt-list-'+postId);
    const empty=list?.querySelector('.cmt-empty'); if(empty)empty.remove();
    list?.insertAdjacentHTML('beforeend',html);
    if(list) list.scrollTop=list.scrollHeight;
  }
  document.getElementById('cc-'+postId).textContent=d.count+' comments';
}

function toggleReply(commentId){
  const row=document.getElementById('reply-row-'+commentId);
  if(!row)return;
  const show=row.style.display==='none';
  row.style.display=show?'block':'none';
  if(show) document.getElementById('reply-inp-'+commentId)?.focus();
}
async function commentLike(btn, commentId){
  btn.disabled=true;
  const fd=new FormData(); fd.append('action','comment_like'); fd.append('comment_id',commentId);
  const res=await fetch('actions.php',{method:'POST',body:fd});
  const d=await res.json();
  btn.classList.toggle('liked',d.liked);
  btn.textContent='Like'+(d.count>0?' ('+d.count+')':'');
  btn.disabled=false;
}
async function editComment(commentId){
  const el=document.getElementById('cmt-text-'+commentId);
  const val=prompt('Edit comment:',el?el.innerText:'');
  if(val===null||val.trim()==='')return;
  const fd=new FormData(); fd.append('action','edit_comment'); fd.append('comment_id',commentId); fd.append('content',val);
  const res=await fetch('actions.php',{method:'POST',body:fd});
  const d=await res.json();
  if(d.error){showToast('Edit failed');return;}
  if(el) el.textContent=d.content;
}
async function deleteComment(commentId,postId){
  if(!confirm('Delete this comment?'))return;
  const fd=new FormData(); fd.append('action','delete_comment'); fd.append('comment_id',commentId); fd.append('post_id',postId);
  const res=await fetch('actions.php',{method:'POST',body:fd});
  const d=await res.json();
  if(d.error){showToast('Delete failed');return;}
  document.getElementById('cmt-'+commentId)?.remove();
  document.getElementById('cc-'+postId).textContent=d.count+' comments';
}

// ── SHARE ──
async function doShare(btn, postId){
  const url=location.origin+location.pathname+'?post='+postId;
  try{await navigator.clipboard.writeText(url);}catch(e){}
  const fd=new FormData(); fd.append('action','share'); fd.append('post_id',postId);
  const res=await fetch('actions.php',{method:'POST',body:fd});
  const d=await res.json();
  document.getElementById('sc-'+postId).textContent=d.count+' shares';
  showToast('🔗 Link copied!');
}

// ── FOLLOW ──
async function doFollow(btn, targetId){
  btn.disabled=true;
  const fd=new FormData(); fd.append('action','follow'); fd.append('target_id',targetId);
  const res=await fetch('actions.php',{method:'POST',body:fd});
  const d=await res.json();
  if(d.following){btn.textContent='Following';btn.classList.add('following');showToast('✅ Following!');}
  else{btn.textContent='Follow';btn.classList.remove('following');}
  btn.disabled=false;
}

// ── FOLLOWER/FOLLOWING MODAL ──
let followModalUserId=null, followModalTab='followers';
async function openFollowModal(userId, tab){
  followModalUserId=userId; followModalTab=tab||'followers';
  document.getElementById('followModal').classList.add('open');
  document.querySelectorAll('.generic-modal-tab').forEach((t,i)=>{
    t.classList.toggle('active',i===(followModalTab==='followers'?0:1));
  });
  loadFollowTab(userId,followModalTab);
}
function switchFollowTab(tab){
  followModalTab=tab;
  document.querySelectorAll('.generic-modal-tab').forEach((t,i)=>t.classList.toggle('active',i===(tab==='followers'?0:1)));
  loadFollowTab(followModalUserId,tab);
}
async function loadFollowTab(userId,tab){
  document.getElementById('followList').innerHTML='<div style="text-align:center;padding:30px"><div class="mini-spinner" style="margin:0 auto"></div></div>';
  const res=await fetch(`actions.php?action=get_follow_list&user_id=${userId}&type=${tab}`);
  const d=await res.json();
  if(!d.users||d.users.length===0){document.getElementById('followList').innerHTML=`<div style="text-align:center;padding:30px;color:var(--t3)">No ${tab} yet</div>`;return;}
  document.getElementById('followList').innerHTML=d.users.map(u=>`
    <div class="user-list-item">
      <a href="profile.php?id=${u.id}" class="user-list-av">${u.avatar_path?`<img src="${u.avatar_path}" alt="">`:u.username.substring(0,2).toUpperCase()}</a>
      <div class="user-list-info">
        <a href="profile.php?id=${u.id}" class="user-list-name">${u.username}${u.is_verified?'<span class="verified"><svg viewBox="0 0 24 24"><path d="M9 12l2 2 4-4M21 12c0 4.97-4.03 9-9 9S3 16.97 3 12 7.03 3 12 3s9 4.03 9 9z"/></svg></span>':''}</a>
        <div class="user-list-sub">${u.follower_count||0} followers</div>
      </div>
      ${u.id!=MY_USER_ID?`<button class="user-list-btn ${u.i_follow?'following':''}" onclick="doFollow(this,${u.id})">${u.i_follow?'Following':'Follow'}</button>`:''}
    </div>`).join('');
}

// ══════════════════════════════════════════════
// ── STORY SYSTEM ──
// ══════════════════════════════════════════════
let storyUsers=[], storyUserIdx=0, storySlideIdx=0, storyTimer=null;

function openStoryCreate(){
  document.getElementById('storyCreateModal').classList.add('open');
}
function closeStoryCreate(){
  document.getElementById('storyCreateModal').classList.remove('open');
}
function setStoryBg(bg){
  document.getElementById('storyBgInput').value=bg;
  document.getElementById('storyPreview').style.background=bg;
  document.querySelectorAll('.story-bg-swatch').forEach(s=>s.classList.toggle('active',s.dataset.bg===bg));
}
document.getElementById('storyImgInput')?.addEventListener('change',function(){
  if(!this.files[0])return;
  const r=new FileReader(); r.onload=e=>{
    document.getElementById('storyPrevImg').src=e.target.result;
    document.getElementById('storyPrevImg').style.display='block';
    document.getElementById('storyPreview').style.background='none';
  }; r.readAsDataURL(this.files[0]);
});

function openStoryViewer(userId){
  // Build list of story-user groups starting from the clicked user
  storyUsers = STORIES_DATA.filter(sg=>sg.user.user_id!=<?=$user_id?>);
  storyUserIdx = storyUsers.findIndex(sg=>sg.user.user_id==userId);
  if(storyUserIdx<0) storyUserIdx=0;
  storySlideIdx=0;
  renderStoryViewer();
  document.getElementById('storyModal').classList.add('open');
  document.body.style.overflow='hidden';
  markStoryViewed();
  startStoryTimer();
}
function closeStory(){
  clearTimeout(storyTimer);
  document.getElementById('storyModal').classList.remove('open');
  document.body.style.overflow='';
}
function renderStoryViewer(){
  if(storyUsers.length===0){closeStory();return;}
  const sg=storyUsers[storyUserIdx];
  if(!sg){closeStory();return;}
  const items=sg.items;
  const item=items[storySlideIdx]||items[0];
  const su=sg.user;
  const si=(su.username||'?').substring(0,2).toUpperCase();
  // Progress bars
  const bars=items.map((_,i)=>`<div class="story-pb"><div class="story-pb-fill" id="spb-${i}" style="width:${i<storySlideIdx?'100%':i===storySlideIdx?'0%':'0%'}"></div></div>`).join('');
  const avHtml=su.avatar_path?`<img src="${su.avatar_path}" alt="">`:`<div style="width:100%;height:100%;display:flex;align-items:center;justify-content:center;font-weight:700;color:#fff;background:linear-gradient(135deg,#6366F1,#8B5CF6)">${si}</div>`;
  const verBadge=su.is_verified?'<span class="verified" style="margin-left:4px"><svg viewBox="0 0 24 24"><path d="M9 12l2 2 4-4M21 12c0 4.97-4.03 9-9 9S3 16.97 3 12 7.03 3 12 3s9 4.03 9 9z"/></svg></span>':'';
  const timeAgo=item.created_at_human||'recently';
  document.getElementById('storyBarTop').innerHTML=`
    <div class="story-progress-bars">${bars}</div>
    <div class="story-info">
      <div class="story-info-av">${avHtml}</div>
      <div>
        <div class="story-info-name" style="display:flex;align-items:center;gap:3px">${su.username||''}${verBadge}</div>
        <div class="story-info-time">${timeAgo}</div>
      </div>
      <div class="story-info-views">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
        ${item.view_count||0}
      </div>
      <button class="story-close" onclick="closeStory()">×</button>
    </div>`;
  // Slide content
  let slideContent='';
  if(item.image_path){
    slideContent=`<img src="${item.image_path}" class="story-full-img" alt="">`;
  } else {
    slideContent=`<div style="width:100%;height:100%;background:${item.bg_color||'#6366F1'};display:flex;align-items:center;justify-content:center;padding:30px"><div style="color:#fff;font-size:24px;font-weight:700;text-align:center;text-shadow:0 2px 8px rgba(0,0,0,.4)">${item.text||''}</div></div>`;
  }
  document.getElementById('storySlides').innerHTML=`<div class="story-slide active">${slideContent}</div>`;
  // Bottom bar
  document.getElementById('storyBottom').innerHTML=`
    <div class="story-emojis">
      ${['❤️','😂','😮','👏','🔥','😢'].map(e=>`<button class="story-emoji-btn" onclick="reactStory(${item.id},'${e}')">${e}</button>`).join('')}
    </div>
    <div class="story-react-row">
      <input class="story-reply-inp" type="text" placeholder="Reply to ${su.username||''}…" id="storyReplyInp" onkeydown="if(event.key==='Enter')sendStoryReply(${item.id})">
      <button class="story-share-btn" onclick="shareStory(${item.id})" title="Share">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>
      </button>
    </div>`;
}
function startStoryTimer(){
  clearTimeout(storyTimer);
  const fillEl=document.getElementById('spb-'+storySlideIdx);
  if(!fillEl)return;
  let start=null, dur=5000;
  function step(ts){
    if(!start)start=ts;
    const pct=Math.min((ts-start)/dur*100,100);
    if(fillEl) fillEl.style.width=pct+'%';
    if(pct<100) storyTimer=requestAnimationFrame(step);
    else advanceStory();
  }
  storyTimer=requestAnimationFrame(step);
}
function advanceStory(){
  const sg=storyUsers[storyUserIdx];
  if(!sg)return;
  if(storySlideIdx<sg.items.length-1){ storySlideIdx++; }
  else if(storyUserIdx<storyUsers.length-1){ storyUserIdx++; storySlideIdx=0; }
  else { closeStory(); return; }
  renderStoryViewer();
  markStoryViewed();
  startStoryTimer();
}
function storyNav(dir){
  clearTimeout(storyTimer);
  const sg=storyUsers[storyUserIdx];
  if(dir===1){
    if(storySlideIdx<(sg?.items.length||1)-1) storySlideIdx++;
    else if(storyUserIdx<storyUsers.length-1){storyUserIdx++;storySlideIdx=0;}
    else{closeStory();return;}
  } else {
    if(storySlideIdx>0) storySlideIdx--;
    else if(storyUserIdx>0){storyUserIdx--;storySlideIdx=0;}
  }
  renderStoryViewer(); markStoryViewed(); startStoryTimer();
}
async function markStoryViewed(){
  const sg=storyUsers[storyUserIdx];
  if(!sg)return;
  const item=sg.items[storySlideIdx];
  if(!item)return;
  const fd=new FormData(); fd.append('action','view_story'); fd.append('story_id',item.id);
  fetch('actions.php',{method:'POST',body:fd});
}
async function reactStory(storyId, emoji){
  const fd=new FormData(); fd.append('action','react_story'); fd.append('story_id',storyId); fd.append('emoji',emoji);
  await fetch('actions.php',{method:'POST',body:fd});
  showToast(emoji+' Reacted!');
}
async function sendStoryReply(storyId){
  const inp=document.getElementById('storyReplyInp');
  if(!inp||!inp.value.trim())return;
  const fd=new FormData(); fd.append('action','reply_story'); fd.append('story_id',storyId); fd.append('content',inp.value.trim());
  inp.value='';
  await fetch('actions.php',{method:'POST',body:fd});
  showToast('Reply sent!');
}
async function shareStory(storyId){
  const url=location.origin+'/story.php?id='+storyId;
  try{await navigator.clipboard.writeText(url);}catch(e){}
  showToast('🔗 Story link copied!');
}

// ── STORY BG PICKER ──
const storyBgRow=document.getElementById('storyBgRow');
if(storyBgRow){
  const preview=document.getElementById('storyPreview');
  preview.style.background='linear-gradient(135deg,#6366F1,#8B5CF6)';
}

// ── INFINITE SCROLL ──
let feedOffset = PAGE_SIZE, feedLoading=false, feedDone=false;
const feedList=document.getElementById('feedList');
const feedLoader=document.getElementById('feedLoader');
const feedEnd=document.getElementById('feedEnd');
async function loadMoreFeed(){
  if(feedLoading||feedDone)return;
  feedLoading=true; feedLoader.classList.add('show');
  const params=new URLSearchParams({action:'load_feed',filter:CURRENT_FILTER,q:CURRENT_Q,offset:feedOffset});
  const res=await fetch('actions.php?'+params.toString());
  const d=await res.json();
  feedLoader.classList.remove('show');
  if(d.html){feedList.insertAdjacentHTML('beforeend',d.html);feedOffset+=PAGE_SIZE;}
  if(!d.has_more){feedDone=true;feedEnd.style.display='block';}
  feedLoading=false;
}
window.addEventListener('scroll',()=>{
  if(window.innerHeight+window.scrollY>=document.body.offsetHeight-400)loadMoreFeed();
});
</script>
</body>
</html>