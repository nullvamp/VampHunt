// Synchronous callbacks only. The volume, its reader and the sink belong to
// the disposable image worker. A browser owns a single open directory.
#include "tsk/fs/tsk_fs_i.h"
#include "tsk/pool/tsk_pool.h"
#include <stdlib.h>

typedef struct {
    TSK_IMG_INFO image;
    void *reader;
    int64_t (*read)(void *, int64_t, char *, size_t);
} Image;

typedef struct {
    void *sink;
    int (*record)(void *, const char *, const char *, uint64_t, int64_t,
                  const void *, int64_t, const char *);
    int (*extent)(void *, uint64_t, uint64_t);
    uint64_t start, end;
    int failed;
} Walk;

static ssize_t read_image(TSK_IMG_INFO *img, TSK_OFF_T off, char *buf, size_t size) {
    Image *i = (Image *)img;
    return (ssize_t)i->read(i->reader, off, buf, size);
}
static void close_image(TSK_IMG_INFO *img) { free(img); }
static void stat_image(TSK_IMG_INFO *img, FILE *fp) {}

typedef struct { int64_t start, bytes; int invalid; } Allocation;

static TSK_WALK_RET_ENUM check_block(TSK_FS_FILE *file, TSK_OFF_T off,
    TSK_DADDR_T addr, char *buf, size_t size, TSK_FS_BLOCK_FLAG_ENUM flags, void *ctx) {
    Allocation *a = ctx;
    TSK_FS_INFO *fs = file->fs_info;
    if (!(flags & TSK_FS_BLOCK_FLAG_UNALLOC) || !(flags & TSK_FS_BLOCK_FLAG_RAW)
        || flags & (TSK_FS_BLOCK_FLAG_ALLOC | TSK_FS_BLOCK_FLAG_SPARSE | TSK_FS_BLOCK_FLAG_META)
        || off != a->bytes || addr > fs->last_block_act
        || size > (uint64_t)(INT64_MAX - a->bytes)) {
        a->invalid = 1;
        return TSK_WALK_STOP;
    }
    if (!off) a->start = addr * fs->block_size;
    a->bytes += size;
    return TSK_WALK_CONT;
}

static const char *deleted_stream(TSK_FS_FILE *f, const TSK_FS_ATTR **result, int64_t *first);

static TSK_WALK_RET_ENUM deleted_file(TSK_FS_FILE *f, const char *path, void *ctx) {
    Walk *w = ctx;
    TSK_FS_META *m = f->meta;
    if (!f->name || !f->name->name || TSK_FS_IS_DIR_NAME(f->name->type)
        || !(f->name->flags & TSK_FS_NAME_FLAG_UNALLOC)
        || (m && m->type != TSK_FS_META_TYPE_REG && !(m->flags & TSK_FS_META_FLAG_ALLOC)))
        return TSK_WALK_CONT;
    const TSK_FS_ATTR *attr = NULL;
    int64_t first = -1;
    const char *reason = deleted_stream(f, &attr, &first);
    w->failed = w->record(w->sink, path ? path : "", f->name->name, f->name->meta_addr,
        m && (m->flags & TSK_FS_META_FLAG_UNALLOC) ? m->size : -1,
        reason ? NULL : attr, first, reason);
    return w->failed ? TSK_WALK_STOP : TSK_WALK_CONT;
}

static const char *deleted_stream(TSK_FS_FILE *f, const TSK_FS_ATTR **result, int64_t *first) {
    TSK_FS_META *m = f->meta;
    const TSK_FS_ATTR *attr = NULL;
    const char *reason = NULL;
    Allocation a = {-1,0,0};
    if (!m || !(m->flags & TSK_FS_META_FLAG_UNALLOC) || (m->flags & TSK_FS_META_FLAG_ALLOC))
        reason = "Missing or reused file record";
    else if (m->size <= 0 || m->size > f->fs_info->img_info->size)
        reason = "Missing or invalid file length";
    else if (!(attr = tsk_fs_file_attr_get(f)) || attr->size != m->size
             || (attr->flags & (TSK_FS_ATTR_ENC | TSK_FS_ATTR_COMP)))
        reason = "No verifiable default data stream";
    else if (!(attr->flags & TSK_FS_ATTR_RES)) {
        if (attr->nrd.initsize < attr->size ||
            tsk_fs_attr_walk(attr, TSK_FS_FILE_WALK_FLAG_AONLY, check_block, &a)
            || a.invalid || a.bytes != m->size)
            reason = "Reused, missing or incomplete data blocks";
    }
    *first = a.start;
    *result = reason ? NULL : attr;
    return reason;
}

static int flush_extent(Walk *w) {
    if (w->end > w->start)
        w->failed = w->extent(w->sink, w->start, w->end - w->start);
    return w->failed;
}

static TSK_WALK_RET_ENUM free_block(const TSK_FS_BLOCK *b, void *ctx) {
    Walk *w = ctx;
    if (!(b->flags & TSK_FS_BLOCK_FLAG_UNALLOC) || (b->flags & TSK_FS_BLOCK_FLAG_ALLOC))
        return TSK_WALK_CONT;
    uint64_t start = b->addr * b->fs_info->block_size;
    if (start != w->end) {
        if (flush_extent(w)) return TSK_WALK_STOP;
        w->start = start;
    }
    w->end = start + b->fs_info->block_size;
    return TSK_WALK_CONT;
}

// Persist the surviving run list alongside recovered data. Each physical
// run has already passed the allocation checks in deleted_stream().
int vh_runs(const TSK_FS_ATTR *a, void *ctx, void (*run)(void *, uint64_t, uint64_t, uint64_t)) {
    if (!a || !(a->flags & TSK_FS_ATTR_NONRES) || !a->fs_file) return 0;
    uint64_t block = a->fs_file->fs_info->block_size;
    int count = 0;
    for (const TSK_FS_ATTR_RUN *r=a->nrd.run; r; r=r->next) {
        if (count >= 4096 || !block || r->flags || r->addr > UINT64_MAX/block ||
            r->offset > UINT64_MAX/block || r->len > UINT64_MAX/block) return -1;
        if (r->offset * block >= (uint64_t)a->size) break;
        uint64_t left = a->size - r->offset * block;
        run(ctx,r->offset*block,r->addr*block,r->len*block < left ? r->len*block : left);
        count++;
    }
    return count;
}

int64_t vh_attr_read(const TSK_FS_ATTR *attr, int64_t off, char *buf, size_t n) {
    return tsk_fs_attr_read(attr, off, buf, n, TSK_FS_FILE_READ_FLAG_NONE);
}

typedef struct {
    TSK_IMG_INFO *img, *member;
    const TSK_POOL_INFO *pool;
    TSK_FS_INFO *fs;
    TSK_FS_DIR *dir;
} Browser;

void vh_browser_close(Browser *b) {
    if (!b) return;
    if (b->dir) tsk_fs_dir_close(b->dir);
    if (b->fs) tsk_fs_close(b->fs);
    if (b->member) tsk_img_close(b->member);
    if (b->pool) tsk_pool_close(b->pool);
    if (b->img) tsk_img_close(b->img);
    free(b);
}

static Browser *open_image(void *reader, int64_t size,
    int64_t (*read)(void *, int64_t, char *, size_t)) {
    Image *i = calloc(1, sizeof(Image));
    Browser *b = calloc(1, sizeof(Browser));
    if (!i || !b) { free(i); free(b); return NULL; }
    i->reader = reader;
    i->read = read;
    b->img = tsk_img_open_external(i, size, 512, read_image, close_image, stat_image);
    if (!b->img) { free(i); free(b); return NULL; }
    return b;
}

static int open_pool(Browser *b) {
    b->pool = tsk_pool_open_img_sing(b->img, 0, TSK_POOL_TYPE_APFS);
    return b->pool && b->pool->block_size && b->pool->num_blocks > 0 &&
        b->pool->num_blocks <= (uint64_t)b->img->size / b->pool->block_size &&
        b->pool->num_vols > 0 && b->pool->num_vols <= 100;
}

// APFS members share the allocation map. Their starting blocks identify
// superblocks, not offsets at which the partition view can be sliced.
int vh_apfs_volumes(void *reader, int64_t size,
        int64_t (*read)(void *, int64_t, char *, size_t),
        void *ctx, void (*volume)(void *, uint64_t, const char *, int)) {
    Browser *b = open_image(reader, size, read);
    if (!b) return -1;
    int count = 0;
    if (open_pool(b)) {
        const TSK_POOL_VOLUME_INFO *v = b->pool->vol_list;
        while (v && count < b->pool->num_vols && v->block < b->pool->num_blocks) {
            volume(ctx, v->block, v->desc ? v->desc : "",
                !!(v->flags & TSK_POOL_VOLUME_FLAG_ENCRYPTED));
            count++;
            v = v->next;
        }
        if (v || count != b->pool->num_vols) count = -1;
    }
    vh_browser_close(b);
    return count;
}

Browser *vh_browser_open(void *reader, int64_t size, int kind, uint64_t block,
    int64_t (*read)(void *, int64_t, char *, size_t)) {
    Browser *b = open_image(reader, size, read);
    if (!b) return NULL;
    if (kind == 5) {
        if (open_pool(b)) {
            const TSK_POOL_VOLUME_INFO *v = b->pool->vol_list;
            for (int n = 0; v && n < b->pool->num_vols; n++, v = v->next) {
                if (v->block != block || (v->flags & TSK_POOL_VOLUME_FLAG_ENCRYPTED)) continue;
                b->member = b->pool->get_img_info(b->pool, block);
                if (b->member) b->fs = tsk_fs_open_img(b->member, 0, TSK_FS_TYPE_APFS);
                break;
            }
        }
    } else {
        TSK_FS_TYPE_ENUM type = kind == 1 ? TSK_FS_TYPE_NTFS_DETECT :
            kind == 2 ? TSK_FS_TYPE_FAT_DETECT : kind == 3 ? TSK_FS_TYPE_EXT_DETECT :
            TSK_FS_TYPE_HFS;
        b->fs = tsk_fs_open_img(b->img, 0, type);
    }
    if (!b->fs || !b->fs->block_size || b->fs->last_block_act >= (uint64_t)size / b->fs->block_size) {
        vh_browser_close(b);
        return NULL;
    }
    return b;
}

int vh_recover(void *reader, int64_t size, int kind, uint64_t block,
    int64_t (*read)(void *, int64_t, char *, size_t),
    void *sink, int (*record)(void *, const char *, const char *, uint64_t, int64_t,
                              const void *, int64_t, const char *),
    int (*extent)(void *, uint64_t, uint64_t)) {
    Browser *b = vh_browser_open(reader, size, kind, block, read);
    if (!b) return -1;
    TSK_FS_INFO *fs = b->fs;
    int result = 0;
    Walk w = {sink, record, extent, 0, 0, 0};
    if (record && kind != 5 && tsk_fs_dir_walk(fs, fs->root_inum,
        TSK_FS_DIR_WALK_FLAG_UNALLOC | TSK_FS_DIR_WALK_FLAG_RECURSE, deleted_file, &w))
        result |= 1;
    if (extent && b->pool) {
        TSK_FS_ATTR_RUN *runs = tsk_pool_unallocated_runs(b->pool);
        for (TSK_FS_ATTR_RUN *r = runs; r && !w.failed; r = r->next) {
            if (!r->len || r->addr >= b->pool->num_blocks ||
                    r->len > b->pool->num_blocks - r->addr) { result |= 2; break; }
            w.failed = extent(sink, r->addr * b->pool->block_size, r->len * b->pool->block_size);
        }
        if (runs) tsk_fs_attr_run_free(runs);
    } else if (!w.failed && extent) {
        if (tsk_fs_block_walk(fs, fs->first_block, fs->last_block_act,
            TSK_FS_BLOCK_WALK_FLAG_UNALLOC | TSK_FS_BLOCK_WALK_FLAG_CONT |
            TSK_FS_BLOCK_WALK_FLAG_META | TSK_FS_BLOCK_WALK_FLAG_AONLY, free_block, &w))
            result |= 2;
        if (!w.failed) flush_extent(&w);
    }
    vh_browser_close(b);
    return result;
}

static int live_entry(TSK_FS_FILE *f) {
    return f && f->name && f->meta && (f->name->flags & TSK_FS_NAME_FLAG_ALLOC)
        && !(f->name->flags & TSK_FS_NAME_FLAG_UNALLOC)
        && (f->meta->flags & TSK_FS_META_FLAG_ALLOC) && !(f->meta->flags & TSK_FS_META_FLAG_UNALLOC);
}
static int visible(const TSK_FS_NAME *n) {
    return n && n->name && n->name[0] && strcmp(n->name, ".") && strcmp(n->name, "..")
        && n->type != TSK_FS_NAME_TYPE_VIRT_DIR && n->type != TSK_FS_NAME_TYPE_VIRT;
}
static int reparse(TSK_FS_FILE *f) {
    return TSK_FS_TYPE_ISNTFS(f->fs_info->ftype)
        && tsk_fs_file_attr_get_type(f, TSK_FS_ATTR_TYPE_NTFS_REPARSE, 0, 0) != NULL;
}
int vh_browser_list(Browser *b, const size_t *path, size_t depth, void *ctx,
                    int (*item)(void *, size_t, const char *, int, int)) {
    if (depth > 128) return -1;
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(b->fs, b->fs->root_inum);
    if (!dir) return -1;
    for (size_t i = 0; i < depth; i++) {
        const TSK_FS_NAME *n = tsk_fs_dir_get_name(dir, path[i]);
        TSK_FS_FILE *f = visible(n) ? tsk_fs_dir_get(dir, path[i]) : NULL;
        int ok = live_entry(f) && f->meta->type == TSK_FS_META_TYPE_DIR && !reparse(f);
        TSK_INUM_T next = ok ? f->meta->addr : 0;
        if (f) tsk_fs_file_close(f);
        tsk_fs_dir_close(dir);
        if (!ok || !(dir = tsk_fs_dir_open_meta(b->fs, next))) return -1;
    }
    size_t count = tsk_fs_dir_getsize(dir);
    for (size_t i = 0; i < count; i++) {
        const TSK_FS_NAME *n = tsk_fs_dir_get_name(dir, i);
        if (visible(n) && item(ctx, i, n->name, TSK_FS_IS_DIR_NAME(n->type),
                !!(n->flags & TSK_FS_NAME_FLAG_UNALLOC))) {
            tsk_fs_dir_close(dir);
            return -2;
        }
    }
    if (b->dir) tsk_fs_dir_close(b->dir);
    b->dir = dir;
    return 0;
}

typedef struct {
    uint64_t record;
    int64_t size, modified, created, accessed;
    uint32_t modified_ns, created_ns, accessed_ns;
    int kind;
} BrowserInfo;
int vh_browser_info(Browser *b, size_t index, BrowserInfo *out) {
    if (!b->dir) return -1;
    const TSK_FS_NAME *n = tsk_fs_dir_get_name(b->dir, index);
    if (!visible(n)) return -1;
    out->record = n->meta_addr;
    out->size = -1;
    TSK_FS_FILE *f = tsk_fs_dir_get(b->dir, index);
    if (!f) return 0;
    TSK_FS_META *m = f->meta;
    int deleted = (n->flags & TSK_FS_NAME_FLAG_UNALLOC) && m
        && (m->flags & TSK_FS_META_FLAG_UNALLOC) && !(m->flags & TSK_FS_META_FLAG_ALLOC);
    if (live_entry(f) || deleted) {
        out->modified = m->mtime;
        out->modified_ns = m->mtime_nano;
        out->created = m->crtime;
        out->created_ns = m->crtime_nano;
        out->accessed = m->atime;
        out->accessed_ns = m->atime_nano;
        if (m->type == TSK_FS_META_TYPE_LNK || reparse(f)) out->kind = 3;
        else if (m->type == TSK_FS_META_TYPE_DIR && !deleted) out->kind = 2;
        else if (m->type == TSK_FS_META_TYPE_CHR || m->type == TSK_FS_META_TYPE_BLK ||
                 m->type == TSK_FS_META_TYPE_FIFO || m->type == TSK_FS_META_TYPE_SOCK ||
                 m->type == TSK_FS_META_TYPE_WHT) out->kind = 4; /* no regular file contents */
        else if (m->type == TSK_FS_META_TYPE_REG && m->size >= 0) {
            out->kind = 1;
            out->size = m->size;
        }
    }
    tsk_fs_file_close(f);
    return 0;
}

// Return the recorded target text only. Never open the link or a host path.
size_t vh_browser_link(Browser *b, size_t index, unsigned char *out, size_t capacity) {
    if (!b->dir || !visible(tsk_fs_dir_get_name(b->dir, index))) return 0;
    TSK_FS_FILE *f = tsk_fs_dir_get(b->dir, index);
    if (!f) return 0;
    size_t len = 0;
    if (live_entry(f) && f->meta->type == TSK_FS_META_TYPE_LNK && f->meta->link) {
        while (len < capacity && f->meta->link[len]) len++;
        if (len < capacity) memcpy(out, f->meta->link, len);
        else len = 0;
    }
    tsk_fs_file_close(f);
    return len;
}

// Enumerate named $DATA only. Never return the data of a stale record.
int vh_streams(Browser *b, size_t index, void *ctx,
    int (*stream)(void *, uint16_t, const char *, int64_t)) {
    if (!b->dir || !TSK_FS_TYPE_ISNTFS(b->fs->ftype)) return 0;
    TSK_FS_FILE *f = tsk_fs_dir_get(b->dir, index);
    int status = 0;
    if (live_entry(f) && !reparse(f)) {
        int count = tsk_fs_file_attr_getsize(f);
        for (int i = 0; i < count; i++) {
            const TSK_FS_ATTR *a = tsk_fs_file_attr_get_idx(f, i);
            if (a && a->type == TSK_FS_ATTR_TYPE_NTFS_DATA && a->name && *a->name &&
                !(a->flags & TSK_FS_ATTR_ENC) && a->size >= 0 &&
                stream(ctx, a->id, a->name, a->size)) { status = -1; break; }
        }
    }
    if (f) tsk_fs_file_close(f);
    return status;
}

// A validated compressed stream is borrowed from its owner until vh_release_file.
TSK_FS_FILE *vh_ntfs_data(Browser *b, uint64_t record, uint16_t seq, const char *name,
                          int64_t length, const TSK_FS_ATTR **out) {
    if (!TSK_FS_TYPE_ISNTFS(b->fs->ftype)) return NULL;
    TSK_FS_FILE *f = tsk_fs_file_open_meta(b->fs, NULL, record);
    if (f && f->meta && f->meta->addr == record && f->meta->seq == seq &&
        (f->meta->flags & TSK_FS_META_FLAG_ALLOC) && !reparse(f)) {
        int count = tsk_fs_file_attr_getsize(f);
        for (int i = 0; i < count; i++) {
            const TSK_FS_ATTR *a = tsk_fs_file_attr_get_idx(f, i);
            if (a && a->type == TSK_FS_ATTR_TYPE_NTFS_DATA && !(a->flags & TSK_FS_ATTR_ENC)
                && a->size == length && !strcmp(name, a->name ? a->name : "")) {
                *out = a;
                return f;
            }
        }
    }
    if (f) tsk_fs_file_close(f);
    return NULL;
}
void vh_release_file(TSK_FS_FILE *file) { tsk_fs_file_close(file); }

// Verify the selected entry again before reading. Deleted names cannot expose
// a replacement file, even if its metadata or data blocks have been reused.
const char *vh_browser_read(Browser *b, size_t index, int stream, int64_t off, char *buf, size_t len,
        void *sink, int (*consume)(void *, const void *, int64_t)) {
    if (!b->dir || !visible(tsk_fs_dir_get_name(b->dir, index))) return "Entry unavailable";
    TSK_FS_FILE *f = tsk_fs_dir_get(b->dir, index);
    if (!f) return "File record unavailable";
    const TSK_FS_ATTR *attr = NULL;
    const char *error = NULL;
    int64_t first;
    if (stream >= 0) {
        if (!TSK_FS_TYPE_ISNTFS(b->fs->ftype) || !live_entry(f) || reparse(f)
                || stream > UINT16_MAX
                || !(attr = tsk_fs_file_attr_get_type(f, TSK_FS_ATTR_TYPE_NTFS_DATA, (uint16_t)stream, 1))
                || !attr->name || !*attr->name || attr->flags & TSK_FS_ATTR_ENC)
            error = "No readable named stream";
        else if (off < 0 || off > attr->size || len > (uint64_t)(attr->size - off))
            error = "Outside the named stream";
    }
    else if (!f->meta || f->meta->type != TSK_FS_META_TYPE_REG || reparse(f))
        error = "No regular file data";
    else if (off < 0 || off > f->meta->size || len > (uint64_t)(f->meta->size - off))
        error = "Outside the file";
    else if (f->name->flags & TSK_FS_NAME_FLAG_UNALLOC)
        error = deleted_stream(f, &attr, &first);
    else if (!live_entry(f) || !(attr = tsk_fs_file_attr_get(f)) || attr->size != f->meta->size
             || (attr->flags & TSK_FS_ATTR_ENC)
             || (TSK_FS_TYPE_ISNTFS(b->fs->ftype) && attr->name && *attr->name))
        error = "No readable default data stream";
    if (!error && consume && consume(sink, attr, attr->size))
        error = "Could not read the entire file";
    if (!error && len && vh_attr_read(attr, off, buf, len) != (int64_t)len)
        error = "The requested bytes could not be read";
    tsk_fs_file_close(f);
    return error;
}
