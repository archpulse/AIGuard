// scanner.rs — File discovery and filtering for the AIGuard scanner.
//
// Walks a directory tree (or reads a single file), skipping binary files,
// oversized files, and directories that should never be scanned (node_modules,
// .git, build artifacts, etc.). Returns a list of FileEntry structs containing
// the path and decoded text content of each scannable file.

use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Maximum file size to scan (1 MiB). Files larger than this are skipped
/// to prevent memory pressure on large monorepos.
const MAX_FILE_SIZE: u64 = 1_048_576;

/// Directories that are always skipped during recursive scanning.
/// These contain generated code, vendored dependencies, or VCS metadata
/// that would produce noise and slow down the scan.
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    "vendor",
    "dist",
    "build",
    ".next",
    ".cache",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "eggs",
    ".eggs",
    "coverage",
    ".nyc_output",
    ".cargo",
];

/// File extensions that indicate binary or non-text content.
/// These files cannot contain source code vulnerabilities and are skipped.
const SKIP_EXTENSIONS: &[&str] = &[
    // Compiled binaries
    "exe", "dll", "so", "dylib", "bin", "obj", "o", "a", "lib",
    // Images
    "png", "jpg", "jpeg", "gif", "ico", "svg", "webp", "bmp", "tiff",
    // Audio/Video
    "mp3", "mp4", "avi", "mov", "wav", "flac", "ogg", "mkv",
    // Archives
    "zip", "tar", "gz", "bz2", "xz", "7z", "rar", "zst",
    // Fonts
    "woff", "woff2", "ttf", "eot", "otf",
    // Documents
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    // Compiled bytecode
    "pyc", "pyo", "class", "wasm",
    // Lock files (auto-generated, very large, not handwritten)
    "lock",
    // Database files
    "db", "sqlite", "sqlite3",
    // Misc binary
    "DS_Store", "ico",
];

/// A single file entry ready for scanning, containing the path and decoded content.
pub struct FileEntry {
    pub path: PathBuf,
    pub content: String,
}

/// Discovers and reads all scannable files under the given path.
///
/// If `root` is a file, returns a single-element vector (if the file is scannable).
/// If `root` is a directory, recursively walks the tree applying all filters.
///
/// Returns a tuple of (scannable files, number of skipped files).
pub fn discover_files(root: &Path) -> (Vec<FileEntry>, usize) {
    let mut entries = Vec::new();
    let mut skipped: usize = 0;

    if root.is_file() {
        match read_if_scannable(root) {
            Some(entry) => entries.push(entry),
            None => skipped += 1,
        }
        return (entries, skipped);
    }

    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !is_skipped_dir(e));

    for result in walker {
        let dir_entry = match result {
            Ok(e) => e,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };

        if !dir_entry.file_type().is_file() {
            continue;
        }

        let path = dir_entry.path();
        match read_if_scannable(path) {
            Some(entry) => entries.push(entry),
            None => skipped += 1,
        }
    }

    (entries, skipped)
}

/// Checks whether a walkdir entry is a directory that should be skipped.
fn is_skipped_dir(entry: &walkdir::DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    SKIP_DIRS.iter().any(|skip| *skip == name.as_ref())
}

/// Attempts to read a file for scanning, applying all filters.
///
/// Returns None if the file should be skipped (binary, too large, unreadable).
fn read_if_scannable(path: &Path) -> Option<FileEntry> {
    // Skip by extension
    if let Some(ext) = path.extension() {
        let ext_str = ext.to_string_lossy().to_lowercase();
        if SKIP_EXTENSIONS.iter().any(|skip| *skip == ext_str.as_str()) {
            return None;
        }
    }

    // Skip by filename patterns
    let file_name = path.file_name()?.to_string_lossy();
    if file_name.starts_with('.') && !file_name.starts_with(".env") {
        // Skip hidden files except .env files (which are security-relevant)
        return None;
    }

    // Check file size
    let metadata = fs::metadata(path).ok()?;
    if metadata.len() > MAX_FILE_SIZE {
        return None;
    }
    if metadata.len() == 0 {
        return None;
    }

    // Read file content
    let bytes = fs::read(path).ok()?;

    // Skip binary files by checking for null bytes in the first 8192 bytes
    let check_len = bytes.len().min(8192);
    if bytes[..check_len].contains(&0) {
        return None;
    }

    // Decode as UTF-8 (lossy: replaces invalid sequences)
    let content = String::from_utf8_lossy(&bytes).into_owned();

    Some(FileEntry {
        path: path.to_path_buf(),
        content,
    })
}
