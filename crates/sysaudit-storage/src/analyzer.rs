use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Video,
    Image,
    Audio,
    Archive,
    Document,
    Code,
    DiskImage,
    Other,
}

impl FileKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Video => "Vidéos",
            Self::Image => "Images",
            Self::Audio => "Audio",
            Self::Archive => "Archives",
            Self::Document => "Documents",
            Self::Code => "Code & Config",
            Self::DiskImage => "Images Disque / ISO",
            Self::Other => "Autres",
        }
    }

    pub fn from_extension(ext: &str) -> Self {
        match ext.to_ascii_lowercase().as_str() {
            "mp4" | "mkv" | "avi" | "mov" | "webm" | "wmv" | "flv" | "m4v" => Self::Video,
            "jpg" | "jpeg" | "png" | "gif" | "webp" | "svg" | "bmp" | "tiff" | "heic" | "avif" => {
                Self::Image
            }
            "mp3" | "flac" | "wav" | "ogg" | "opus" | "m4a" | "aac" => Self::Audio,
            "zip" | "tar" | "gz" | "xz" | "zst" | "bz2" | "7z" | "rar" | "deb" | "rpm" => {
                Self::Archive
            }
            "pdf" | "doc" | "docx" | "odt" | "xls" | "xlsx" | "ods" | "ppt" | "pptx" | "txt"
            | "md" | "epub" | "cbz" => Self::Document,
            "rs" | "py" | "js" | "ts" | "tsx" | "c" | "cpp" | "h" | "hpp" | "java" | "go"
            | "sh" | "toml" | "yaml" | "yml" | "json" | "html" | "css" | "sql" | "xml" => {
                Self::Code
            }
            "iso" | "img" | "qcow2" | "vdi" | "vmdk" | "ova" | "appimage" => Self::DiskImage,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirNode {
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub file_count: usize,
    pub is_dir: bool,
    pub children: Vec<DirNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KindStats {
    pub kind: FileKind,
    pub bytes: u64,
    pub files: usize,
}

#[derive(Debug, Clone)]
pub struct DiskAnalysis {
    pub root: DirNode,
    pub kinds: Vec<KindStats>,
    pub total_bytes: u64,
    pub total_files: usize,
    pub hardlinks_skipped: usize,
    pub duration_ms: u64,
    pub cancelled: bool,
}

/// Rectangle normalisé dans [0.0, 1.0] pour le rendu Treemap interactif.
#[derive(Debug, Clone)]
pub struct TreemapRect {
    pub index: usize,
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

const VIRTUAL_PREFIXES: &[&str] = &["/proc", "/sys", "/dev", "/run"];

fn is_virtual_path(p: &Path) -> bool {
    VIRTUAL_PREFIXES.iter().any(|pre| p.starts_with(pre))
}

fn allocated_bytes(meta: &fs::Metadata) -> u64 {
    meta.blocks().saturating_mul(512)
}

struct AnalyzeCtx<'a> {
    kind_map: BTreeMap<FileKind, (u64, usize)>,
    seen_inodes: HashSet<(u64, u64)>,
    hardlinks_skipped: usize,
    same_file_system: bool,
    root_dev: Option<u64>,
    cancel: Option<&'a AtomicBool>,
}

impl<'a> AnalyzeCtx<'a> {
    fn new(
        same_file_system: bool,
        root_dev: Option<u64>,
        cancel: Option<&'a AtomicBool>,
    ) -> Self {
        Self {
            kind_map: BTreeMap::new(),
            seen_inodes: HashSet::new(),
            hardlinks_skipped: 0,
            same_file_system,
            root_dev,
            cancel,
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }

    fn is_same_fs(&self, meta: &fs::Metadata) -> bool {
        if !self.same_file_system {
            return true;
        }
        match self.root_dev {
            Some(d) => meta.dev() == d,
            None => true,
        }
    }

    /// Retourne `true` si ce fichier doit être comptabilisé, `false` si c'est un hardlink déjà vu.
    fn should_count_file(&mut self, meta: &fs::Metadata) -> bool {
        if meta.nlink() > 1 && !self.seen_inodes.insert((meta.dev(), meta.ino())) {
            self.hardlinks_skipped = self.hardlinks_skipped.saturating_add(1);
            return false;
        }
        true
    }
}

/// Analyse un répertoire jusqu'à `max_tree_depth` niveaux pour le Treemap + agrège tout le sous-arbre,
/// avec déduplication des hardlinks par `(dev, ino)` et taille allouée sur disque (`blocks * 512`).
pub fn analyze_directory(root_path: &Path, max_tree_depth: usize) -> DiskAnalysis {
    analyze_directory_with_options(root_path, max_tree_depth, true, None)
}

/// Variante annulable de `analyze_directory` (reste sur le même système de fichiers).
pub fn analyze_directory_with_cancel(
    root_path: &Path,
    max_tree_depth: usize,
    cancel: &AtomicBool,
) -> DiskAnalysis {
    analyze_directory_with_options(root_path, max_tree_depth, true, Some(cancel))
}

/// Analyse configurable (`same_file_system` + drapeau d'annulation coopérative).
pub fn analyze_directory_with_options(
    root_path: &Path,
    max_tree_depth: usize,
    same_file_system: bool,
    cancel: Option<&AtomicBool>,
) -> DiskAnalysis {
    let start = Instant::now();
    let root_dev = fs::metadata(root_path).ok().map(|m| m.dev());
    let mut ctx = AnalyzeCtx::new(same_file_system, root_dev, cancel);
    let root = build_dir_node(root_path, 0, max_tree_depth, &mut ctx);
    let cancelled = ctx.is_cancelled();

    let mut kinds: Vec<KindStats> = ctx
        .kind_map
        .into_iter()
        .map(|(kind, (bytes, files))| KindStats { kind, bytes, files })
        .collect();
    kinds.sort_by_key(|k| std::cmp::Reverse(k.bytes));

    let total_bytes = root.size_bytes;
    let total_files = root.file_count;
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    DiskAnalysis {
        root,
        kinds,
        total_bytes,
        total_files,
        hardlinks_skipped: ctx.hardlinks_skipped,
        duration_ms,
        cancelled,
    }
}

fn build_dir_node(
    path: &Path,
    depth: usize,
    max_depth: usize,
    ctx: &mut AnalyzeCtx<'_>,
) -> DirNode {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.display().to_string());

    if ctx.is_cancelled() || is_virtual_path(path) {
        return DirNode {
            name,
            path: path.to_path_buf(),
            size_bytes: 0,
            file_count: 0,
            is_dir: true,
            children: Vec::new(),
        };
    }

    if depth >= max_depth {
        let mut size_bytes = 0u64;
        let mut file_count = 0usize;
        for entry in WalkDir::new(path)
            .follow_links(false)
            .same_file_system(ctx.same_file_system)
            .into_iter()
            .filter_entry(|e| !is_virtual_path(e.path()))
            .flatten()
        {
            if ctx.is_cancelled() {
                break;
            }
            if entry.file_type().is_file() {
                if let Ok(m) = entry.metadata() {
                    if !ctx.is_same_fs(&m) || !ctx.should_count_file(&m) {
                        continue;
                    }
                    let len = allocated_bytes(&m);
                    size_bytes = size_bytes.saturating_add(len);
                    file_count = file_count.saturating_add(1);
                    record_kind(entry.path(), len, &mut ctx.kind_map);
                }
            }
        }
        return DirNode {
            name,
            path: path.to_path_buf(),
            size_bytes,
            file_count,
            is_dir: true,
            children: Vec::new(),
        };
    }

    let mut children = Vec::new();
    let mut size_bytes = 0u64;
    let mut file_count = 0usize;

    if let Ok(rd) = fs::read_dir(path) {
        for entry in rd.flatten() {
            if ctx.is_cancelled() {
                break;
            }
            let p = entry.path();
            if is_virtual_path(&p) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !ctx.is_same_fs(&meta) {
                continue;
            }
            if meta.is_dir() {
                let child = build_dir_node(&p, depth + 1, max_depth, ctx);
                size_bytes = size_bytes.saturating_add(child.size_bytes);
                file_count = file_count.saturating_add(child.file_count);
                if child.size_bytes > 0 {
                    children.push(child);
                }
            } else if meta.is_file() {
                if !ctx.should_count_file(&meta) {
                    continue;
                }
                let len = allocated_bytes(&meta);
                size_bytes = size_bytes.saturating_add(len);
                file_count = file_count.saturating_add(1);
                record_kind(&p, len, &mut ctx.kind_map);
                if len > 0 {
                    let fname = entry.file_name().to_string_lossy().to_string();
                    children.push(DirNode {
                        name: fname,
                        path: p,
                        size_bytes: len,
                        file_count: 1,
                        is_dir: false,
                        children: Vec::new(),
                    });
                }
            }
        }
    }

    children.sort_by_key(|c| std::cmp::Reverse(c.size_bytes));
    DirNode {
        name,
        path: path.to_path_buf(),
        size_bytes,
        file_count,
        is_dir: true,
        children,
    }
}

fn record_kind(path: &Path, len: u64, kind_map: &mut BTreeMap<FileKind, (u64, usize)>) {
    let kind = path
        .extension()
        .and_then(|e| e.to_str())
        .map(FileKind::from_extension)
        .unwrap_or(FileKind::Other);
    let entry = kind_map.entry(kind).or_insert((0, 0));
    entry.0 = entry.0.saturating_add(len);
    entry.1 = entry.1.saturating_add(1);
}

/// Calcule une disposition Treemap binaire équilibrée (lisible et sans bandes trop fines).
pub fn compute_treemap_layout(children: &[DirNode], max_items: usize) -> Vec<TreemapRect> {
    let visible: Vec<(usize, &DirNode)> = children
        .iter()
        .enumerate()
        .filter(|(_, c)| c.size_bytes > 0)
        .take(max_items)
        .collect();
    if visible.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(visible.len());
    layout_binary(&visible, 0.0, 0.0, 1.0, 1.0, &mut out);
    out
}

fn layout_binary(
    items: &[(usize, &DirNode)],
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    out: &mut Vec<TreemapRect>,
) {
    if items.is_empty() || w <= 0.0 || h <= 0.0 {
        return;
    }
    if items.len() == 1 {
        let (index, node) = items[0];
        out.push(TreemapRect {
            index,
            name: node.name.clone(),
            path: node.path.clone(),
            size_bytes: node.size_bytes,
            is_dir: node.is_dir,
            x,
            y,
            w,
            h,
        });
        return;
    }

    let total: u64 = items.iter().map(|(_, n)| n.size_bytes).sum();
    if total == 0 {
        return;
    }

    let half = total / 2;
    let mut acc = 0u64;
    let mut split = 1usize;
    for (i, (_, n)) in items.iter().enumerate() {
        acc = acc.saturating_add(n.size_bytes);
        if acc >= half {
            split = (i + 1).min(items.len() - 1);
            break;
        }
    }

    let left_sum: u64 = items[..split].iter().map(|(_, n)| n.size_bytes).sum();
    let ratio = (left_sum as f32 / total as f32).clamp(0.05, 0.95);

    if w >= h {
        let lw = w * ratio;
        layout_binary(&items[..split], x, y, lw, h, out);
        layout_binary(&items[split..], x + lw, y, w - lw, h, out);
    } else {
        let lh = h * ratio;
        layout_binary(&items[..split], x, y, w, lh, out);
        layout_binary(&items[split..], x, y + lh, w, h - lh, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn treemap_layout_covers_unit_square() {
        let nodes = vec![
            DirNode {
                name: "a".into(),
                path: PathBuf::from("/a"),
                size_bytes: 500,
                file_count: 1,
                is_dir: true,
                children: Vec::new(),
            },
            DirNode {
                name: "b".into(),
                path: PathBuf::from("/b"),
                size_bytes: 300,
                file_count: 1,
                is_dir: true,
                children: Vec::new(),
            },
            DirNode {
                name: "c".into(),
                path: PathBuf::from("/c"),
                size_bytes: 200,
                file_count: 1,
                is_dir: false,
                children: Vec::new(),
            },
        ];
        let rects = compute_treemap_layout(&nodes, 10);
        assert_eq!(rects.len(), 3);
        let area: f32 = rects.iter().map(|r| r.w * r.h).sum();
        assert!((area - 1.0).abs() < 0.01);
    }

    #[test]
    fn hardlinks_are_not_double_counted() {
        let dir = std::env::temp_dir().join(format!("sysaudit_hl_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);

        let f1 = dir.join("original.bin");
        let f2 = dir.join("hardlink.bin");
        let _ = fs::write(&f1, vec![7u8; 16_384]);
        let linked = fs::hard_link(&f1, &f2).is_ok();

        if linked {
            let expected_alloc = fs::metadata(&f1).map(|m| allocated_bytes(&m)).unwrap_or(16_384);
            let analysis = analyze_directory(&dir, 3);
            assert!(expected_alloc > 0);
            assert_eq!(analysis.total_bytes, expected_alloc);
            assert_eq!(analysis.total_files, 1);
            assert_eq!(analysis.hardlinks_skipped, 1);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sparse_files_use_allocated_blocks_not_apparent_len() {
        let dir = std::env::temp_dir().join(format!("sysaudit_sparse_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);

        let sparse = dir.join("sparse.img");
        if let Ok(f) = fs::File::create(&sparse) {
            let _ = f.set_len(16 * 1024 * 1024);
            let analysis = analyze_directory(&dir, 0);
            assert_eq!(analysis.total_files, 1);
            assert!(analysis.total_bytes < 1024 * 1024);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn analyze_directory_respects_cancel_flag() {
        let dir = std::env::temp_dir().join(format!("sysaudit_an_cancel_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(dir.join("data.bin"), vec![1u8; 4096]);

        let cancel = AtomicBool::new(true);
        let analysis = analyze_directory_with_cancel(&dir, 3, &cancel);
        assert!(analysis.cancelled);
        assert_eq!(analysis.total_files, 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
