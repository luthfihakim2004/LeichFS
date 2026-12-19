#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <iterator>
#include <limits.h>
#include <memory>
#include <openssl/crypto.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <linux/fs.h>
#include <unistd.h>
#include <vector>

#include "enc/crypto.hpp"
#include "enc/header.hpp"
#include "enc/params.hpp"
#include "fs/core.hpp"
#include "fs/meta.hpp"
#include "util.hpp"

namespace fs {

// ── fs_getattr ────────────────────────────────────────────────────────────────

int fs_getattr(const char* path, struct stat* st, struct fuse_file_info* /*fi*/) {
  std::memset(st, 0, sizeof(*st));

  util::parent_path pp;
  if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), path, pp); rc != 0)
    return rc;

  const char* item = pp.leaf.empty() ? "." : pp.leaf.c_str();

  if (::fstatat(pp.dirfd.get(), item, st, AT_SYMLINK_NOFOLLOW) == -1)
    return -errno;

  if (S_ISREG(st->st_mode)) {
    util::unique_fd fd{::openat(pp.dirfd.get(), item,
                                O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (!fd) return -errno;

    enc::Header h{};
    if (enc::read_header(fd.get(), h) != 0) return -EIO;
    st->st_size = static_cast<off_t>(util::enc::be64toh_u64(h.plain_len_be));
    // fd closed automatically by ~unique_fd()
  }

  return 0;
}


// ── fs_readlink ───────────────────────────────────────────────────────────────

int fs_readlink(const char* path, char* buf, size_t size) {
  util::parent_path pp;
  if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), path, pp); rc != 0)
      return rc;

  char tmp[PATH_MAX];
  const char *item = pp.leaf.empty() ? "." : pp.leaf.c_str();
  ssize_t n = ::readlinkat(pp.dirfd.get(), item, tmp, sizeof(tmp) - 1);
  if (n == -1) return -errno;
  tmp[n] = '\0';

  if (size == 0) return 0;
  const size_t to_cp = std::min<size_t>(static_cast<size_t>(n), size - 1);
  std::memcpy(buf, tmp, to_cp);
  buf[to_cp] = '\0';
  return 0;
}


// ── fs_readdir ────────────────────────────────────────────────────────────────

int fs_readdir(const char* path, void* buf, fuse_fill_dir_t filler,
               off_t /*off*/, struct fuse_file_info* /*fi*/,
               enum fuse_readdir_flags /*flags*/) {
  util::parent_path pp;
  if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), path, pp); rc != 0)
    return rc;

  const char* item = pp.leaf.empty() ? "." : pp.leaf.c_str();
  util::unique_fd dfd{::openat(pp.dirfd.get(), item,
                               O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
  if (!dfd) return -errno;

  // fdopendir takes ownership of the fd; wrap in unique_dir so it's closed
  // by closedir when we're done.
  util::unique_dir dp{::fdopendir(dfd.get())};
  if (!dp) return -errno;
  // fdopendir now owns the fd — prevent double-close.
  (void)dfd.release();

  if (filler(buf, ".",  nullptr, 0, static_cast<fuse_fill_dir_flags>(0))) return 0;
  if (filler(buf, "..",  nullptr, 0, static_cast<fuse_fill_dir_flags>(0))) return 0;
  
  for (;;) {
    errno = 0;
    struct dirent* de = ::readdir(dp.get());
    if (!de) return errno ? -errno : 0;

    if (de->d_name[0] == '.' &&
       (de->d_name[1] == '\0' ||
       (de->d_name[1] == '.' && de->d_name[2] == '\0')))
        continue;
    if (strcmp(de->d_name, ".leichfs.conf") == 0) continue; // [TODO] Hide internal config file

    struct stat st{};
    bool has_stat = false;

    st.st_ino = de->d_ino;
    switch (de->d_type) {
        case DT_REG:  st.st_mode = S_IFREG;  has_stat = true; break;
        case DT_DIR:  st.st_mode = S_IFDIR;  has_stat = true; break;
        case DT_LNK:  st.st_mode = S_IFLNK;  has_stat = true; break;
        case DT_CHR:  st.st_mode = S_IFCHR;  has_stat = true; break;
        case DT_BLK:  st.st_mode = S_IFBLK;  has_stat = true; break;
        case DT_FIFO: st.st_mode = S_IFIFO;  has_stat = true; break;
        case DT_SOCK: st.st_mode = S_IFSOCK; has_stat = true; break;
        case DT_UNKNOWN:
        default:
            if (::fstatat(::dirfd(dp.get()), de->d_name,
                          &st, AT_SYMLINK_NOFOLLOW) == 0)
                has_stat = true;
             else if (errno == ENOENT) continue;
            
            break;
    }

    if (filler(buf, de->d_name,
               has_stat ? &st : nullptr,
               0, static_cast<fuse_fill_dir_flags>(0)))
      return 0;
  }
}


// ── Directory / metadata mutations ───────────────────────────────────────────

int fs_mkdir(const char* path, mode_t mode) {
  util::parent_path pp;
  if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), path, pp); rc != 0)
    return rc;
  return ::mkdirat(pp.dirfd.get(), pp.leaf.c_str(), mode) == -1 ? -errno : 0;
}

int fs_unlink(const char* path) {
  util::parent_path pp;
  if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), path, pp); rc != 0)
    return rc;
  return ::unlinkat(pp.dirfd.get(), pp.leaf.c_str(), 0) == -1 ? -errno : 0;
}

int fs_rmdir(const char* path) {
  util::parent_path pp;
  if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), path, pp); rc != 0)
    return rc;
  return ::unlinkat(pp.dirfd.get(), pp.leaf.c_str(), AT_REMOVEDIR) == -1 ? -errno : 0;
}

int fs_symlink(const char* to, const char* from) {
  util::parent_path pp;
  if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), from, pp); rc != 0)
    return rc;
  return ::symlinkat(to, pp.dirfd.get(), pp.leaf.c_str()) == -1 ? -errno : 0;
}

int fs_rename(const char* from, const char* to, unsigned int flags) {
  util::parent_path fpp, tpp;
  if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), from, fpp); rc != 0) return rc;
  if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), to,   tpp); rc != 0) return rc;

#if defined(__linux__) && defined(__NR_renameat2)
  int ok = static_cast<int>(::syscall(__NR_renameat2,
                                       fpp.dirfd.get(), fpp.leaf.c_str(),
                                       tpp.dirfd.get(), tpp.leaf.c_str(),
                                       flags));
  return ok == -1 ? -errno : 0;
#else
  if (flags != 0) return -ENOTSUP;
  return ::renameat(fpp.dirfd.get(), fpp.leaf.c_str(),
                    tpp.dirfd.get(), tpp.leaf.c_str()) == -1 ? -errno : 0;
#endif
}

int fs_chmod(const char* path, mode_t mode, struct fuse_file_info* /*fi*/) {
  util::parent_path pp;
  if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), path, pp); rc != 0)
    return rc;
  const char* item = pp.leaf.empty() ? "." : pp.leaf.c_str();
  return ::fchmodat(pp.dirfd.get(), item, mode, AT_SYMLINK_NOFOLLOW) == -1 ? -errno : 0;
}

int fs_chown(const char* path, uid_t uid, gid_t gid, struct fuse_file_info* /*fi*/) {
  util::parent_path pp;
  if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), path, pp); rc != 0)
    return rc;
  const char* item = pp.leaf.empty() ? "." : pp.leaf.c_str();
  return ::fchownat(pp.dirfd.get(), item, uid, gid, AT_SYMLINK_NOFOLLOW) == -1
         ? -errno : 0;
}

int fs_utimens(const char* path, const struct timespec tv[2],
               struct fuse_file_info* /*fi*/) {
  util::parent_path pp;
  if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), path, pp); rc != 0)
    return rc;
  const char* item = pp.leaf.empty() ? "." : pp.leaf.c_str();
  return ::utimensat(pp.dirfd.get(), item, tv, AT_SYMLINK_NOFOLLOW) == -1
         ? -errno : 0;
}


// ── fs_truncate ───────────────────────────────────────────────────────────────
//
// TODO (crash-atomicity):
// Shrink currently truncates ciphertext before updating the header length.
// This can leave the on-disk header advertising old_len if the header update fails 
// or crashes after ftruncate().
//
// Ordering plan:
// - Prepare the surviving partial chunk (if any)
// - Commit new_len to the header
// - Update shared in-memory length
// - Truncate excess ciphertext
//
// Caveat: rewriting the surviving partial chunk befor committing
// can corrupt the old logical file if the operation fails or crashes.
// A transactional solution is needed to make partial-chunk shrink crash-safe

int fs_truncate(const char* path, off_t size, struct fuse_file_info* fi) {
  if (size < 0) return -EINVAL;

  const uint64_t new_len = static_cast<uint64_t>(size);
  if (new_len > util::fs::MAX_PLAIN_LEN) return -EFBIG;
  // ── Obtain FH ──────────────────────────────────────────────────────────
  FH* fh = (fi && fi->fh) ? reinterpret_cast<FH*>(fi->fh) : nullptr;
  if (fh && !fh->wr) return -EBADF;

  // If we don't have an open FH, build a temporary one on the stack.
  // unique_ptr so ~FH() runs (zeroes key, closes fd) on every exit path.
  std::unique_ptr<FH> temp_fh;
  if (!fh) {
    util::parent_path pp;
    if (int rc = util::fs::walk_parent(ctx()->rootfd.get(), path, pp); rc != 0)
      return rc;

    // Force O_RDWR so make_fh can write
    // Add fstat check for clearer error message later
    int oflags = O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
    util::unique_fd fd{::openat(pp.dirfd.get(),
                                pp.leaf.empty() ? "." : pp.leaf.c_str(),
                                oflags)};
    if (!fd) return -errno;

    enc::Header h{};
    if (enc::read_header(fd.get(), h) != 0) return -EINVAL;

    // Shared state: use the on-disk length as the initial value.
    const uint64_t ondisk_len = util::enc::be64toh_u64(h.plain_len_be);

    int err = 0;
    temp_fh = util::fs::make_fh(std::move(fd), h, oflags, ondisk_len, err);
    if (!temp_fh) return err;

    fh = temp_fh.get();
  }

  // ── Perform truncation under exclusive lock ────────────────────────────
  std::unique_lock lk(fh->shared->mtx_);

  const uint64_t old_len = fh->shared->plain_len_unlocked();
  if (new_len == old_len) return 0;

  const uint32_t csz = fh->chunk_sz;

  // ── SHRINK ────────────────────────────────────────────────────────────
  if (new_len < old_len) {
    const uint64_t last_chunk = new_len / csz;
    const size_t   tail_len   = static_cast<size_t>(new_len % csz);

    if (tail_len > 0) {
      // The last surviving chunk needs to be re-encrypted at the new size.
      const uint64_t ch_start = last_chunk * static_cast<uint64_t>(csz);
      const size_t   ex_len   = ch_start < old_len
          ? static_cast<size_t>(std::min<uint64_t>(csz, old_len - ch_start))
          : 0;

      std::vector<uint8_t> pbuf(ex_len);
      struct Scrub {
          std::vector<uint8_t>& b;
          ~Scrub() { OPENSSL_cleanse(b.data(), b.size()); }
      } scrub{pbuf};

      if (ex_len > 0) 
          if (int rc = util::fs::read_chunk(*fh, last_chunk, ex_len, pbuf); rc != 0) return rc;
      if (tail_len < pbuf.size()) { OPENSSL_cleanse(pbuf.data() + tail_len, pbuf.size() - tail_len); }
      pbuf.resize(tail_len);
      if (int rc = util::fs::write_chunk(*fh, last_chunk, pbuf, tail_len); rc != 0) return rc;

      const uint64_t cut = util::fs::cipher_tail_off(last_chunk, tail_len, csz);
      if (::ftruncate(fh->fd.get(), static_cast<off_t>(cut)) == -1)
        return -errno;
    } else {
      // Exact chunk boundary — just punch off ciphertext.
      const uint64_t cut = util::fs::cipher_chunk_off(last_chunk, csz);
      if (::ftruncate(fh->fd.get(), static_cast<off_t>(cut)) == -1)
        return -errno;
    }

  // ── GROW ──────────────────────────────────────────────────────────────
  } else {
      if (int rc = util::fs::grow_zero(*fh, old_len, new_len); rc != 0) return rc;
  }

  // ── Commit new logical length ─────────────────────────────────────────
  if (int rc = util::fs::update_plain_len(fh->fd.get(), new_len); rc != 0){
      // Shrink may already have removed ciphertext.
      // Keep shared state consitent with the backing file even on failure
      if (new_len < old_len) fh->shared->set_plain_len_unlocked(new_len);
      return rc;
  };
  fh->shared->set_plain_len_unlocked(new_len);

  return 0;
  // temp_fh (if created) is destroyed here: ~FH() closes fd and zeroes key.
}


// ── fs_statfs ────────────────────────────────────────────────────────────────

int fs_statfs(const char* /*path*/, struct statvfs* st) {
  if (!st) return -EINVAL;
  if (::fstatvfs(ctx()->rootfd.get(), st) == -1) return -errno;
  st->f_namemax = std::min<unsigned long>(st->f_namemax, 255UL);
  return 0;
}


// ── fs_access ────────────────────────────────────────────────────────────────
//
// NOTE: leichfs should be mounted with -o default_permissions.
// When that option is active the kernel performs all access checks itself
// using the uid/gid/mode returned by fs_getattr, and this function is never
// called.  The implementation below is a best-effort fallback for the rare
// case where the caller omits default_permissions.

int fs_access(const char* path, int mask) {
  struct stat st{};
  if (int rc = fs_getattr(path, &st, nullptr); rc != 0) return rc;

  const auto* c = ::fuse_get_context();
  if (!c)          return -EIO;
  if (c->uid == 0) return 0; // bypass root permission check

  if (mask == F_OK) return 0; // existence already confirmed by fs_getattr

  const uid_t  uid = c->uid;
  const gid_t  gid = c->gid;
  const mode_t m   = st.st_mode;

  // Select the permission bits applicable to this caller.
  mode_t applicable;
  if (uid == st.st_uid)      applicable = (m >> 6) & 7;
  else if (gid == st.st_gid) applicable = (m >> 3) & 7;
  else                       applicable = m & 7;

  // R_OK=4, W_OK=2, X_OK=1 map directly onto rwx bits.
  if ((mask & R_OK) && !(applicable & 4)) return -EACCES;
  if ((mask & W_OK) && !(applicable & 2)) return -EACCES;
  if ((mask & X_OK) && !(applicable & 1)) return -EACCES;

  return 0;
}

} // namespace fs
