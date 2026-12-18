#include "util.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <linux/openat2.h>
#include <openssl/crypto.h>
#include <pwd.h>
#include <string>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "enc/header.hpp"
#include "enc/params.hpp"
#include "enc/crypto.hpp"
#include "fs/core.hpp"


// ────────────────────────────────────────────────────────────────────────────
// util
// ────────────────────────────────────────────────────────────────────────────
namespace util {

// Validate the requirements of the backing dir
unique_fd validate_root_path(const char* path) {
  struct open_how how{};
  how.flags   = O_PATH | O_DIRECTORY | O_CLOEXEC;
  how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
  int fd = static_cast<int>(::syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how)));
  return unique_fd{fd};  // fd is -1 on failure; unique_fd::valid() reflects that
}

} // namespace util


// ────────────────────────────────────────────────────────────────────────────
// util::fs
// ────────────────────────────────────────────────────────────────────────────
namespace util::fs {

int read_chunk(::fs::FH &fh, uint64_t idx, size_t ex_len, std::vector<uint8_t> &pbuf){
    if(pbuf.size() < ex_len) return -EINVAL;

    const size_t clen = ::enc::NONCE_SIZE + ex_len + ::enc::TAG_SIZE;
    std::vector<uint8_t> cbuf(clen);
    if (int rc = pread_exact(fh.fd.get(), cbuf.data(), clen, static_cast<off_t>(cipher_chunk_off(idx, fh.chunk_sz))); rc != 0) 
        return rc;
    uint8_t aad[::enc::AAD_PREFIX_LEN + 8];
    enc::build_aad(aad, fh.aad_prefix, idx);
    return ::enc::aesgcm_decrypt(fh.dec_ctx.get(), fh.file_key.data(), cbuf.data(),
            cbuf.data() + ::enc::NONCE_SIZE, ex_len, aad, sizeof(aad),
            cbuf.data() + ::enc::NONCE_SIZE + ex_len, pbuf.data()) == 0
        ? 0 : -EBADMSG;
}

int write_chunk(::fs::FH &fh, uint64_t idx, const std::vector<uint8_t> &pbuf, size_t plain_len){
    if(pbuf.size() < plain_len) return -EINVAL;
    const size_t wlen = ::enc::NONCE_SIZE + plain_len + ::enc::TAG_SIZE;
    std::vector<uint8_t> cbuf(wlen);
    if(enc::build_nonce(cbuf.data(), idx) != 0) return -EIO;
    uint8_t aad[::enc::AAD_PREFIX_LEN + 8];
    enc::build_aad(aad, fh.aad_prefix, idx);
    if(::enc::aesgcm_encrypt(fh.enc_ctx.get(), fh.file_key.data(), cbuf.data(), 
                pbuf.data(), plain_len, aad, sizeof(aad),
                cbuf.data() + ::enc::NONCE_SIZE,
                cbuf.data() + ::enc::NONCE_SIZE + plain_len) != 0)
        return -EIO;
    if (int rc = pwrite_exact(fh.fd.get(), cbuf.data(), wlen, static_cast<off_t>(cipher_chunk_off(idx, fh.chunk_sz))); rc != 0) 
        return rc;
    return 0;
}

int grow_zero(::fs::FH &fh, uint64_t old_len, uint64_t new_len){
    if (new_len > MAX_PLAIN_LEN) return -EFBIG;
    if (new_len <= old_len) return 0;

    const uint32_t csz = fh.chunk_sz;
    std::vector<uint8_t> pbuf(csz);
    struct Scrub {
        std::vector<uint8_t>& b;
        ~Scrub() { OPENSSL_cleanse(b.data(), b.size()); }
    } scrub{pbuf};

    for(uint64_t pos = old_len; pos < new_len;){
        const uint64_t idx      = chunk_index(pos, csz);
        const size_t off_in     = chunk_off(pos, csz);
        const size_t fill       = static_cast<size_t>(std::min<uint64_t>(csz - off_in, new_len - pos));
        const uint64_t ch_start = pos - off_in;
        const size_t ex_len     = ch_start < old_len ?
            static_cast<size_t>(std::min<uint64_t>(csz, old_len - ch_start)) : 0;
        std::fill(pbuf.begin(), pbuf.end(), uint8_t{0});
        if(ex_len > 0)
            if(int rc = read_chunk(fh, idx, ex_len, pbuf); rc != 0) return rc;
        if(int rc = write_chunk(fh, idx, pbuf, std::max(ex_len, off_in + fill)); rc != 0) return rc;
        pos += fill;
    }
    return 0;
}

std::unique_ptr<::fs::FH> make_fh(util::unique_fd         fd,
                                   const  ::enc::Header& h,
                                   int         oflags,
                                   uint64_t    init_len,
                                   int&        out_err) {
  auto fh = std::make_unique<::fs::FH>();
  fh->fd      = std::move(fd);
  fh->oflags  = oflags;
  fh->chunk_sz = h.chunk_sz;
  fh->wr      = (oflags & O_ACCMODE) != O_RDONLY;

  fh->shared = ::fs::ctx()->registry.acquire(fh->fd.get(), init_len);
  if (!fh->shared) { out_err = -EIO; return nullptr; }

  // Derive per-file key material from the master key (stored in FSCtx)
  // and the per-file salt (stored in the on-disk header).
  // The master key never leaves FSCtx after mount time.
  if (::enc::derive_file_material(::fs::ctx()->master_key.raw(), h.salt,
                                fh->file_key.raw()/*, fh->nonce_base*/) != 0) {
    out_err = -EIO;
    return nullptr;
  }
  // master_key stays in FSCtx — never copied, never zeroed here.

  // Initialize reusable EVP contexts — cipher and IV length set once here,
  // re-keyed on every encrypt/decrypt call without reallocation.
  fh->enc_ctx.reset(EVP_CIPHER_CTX_new());
  fh->dec_ctx.reset(EVP_CIPHER_CTX_new());
  if (!fh->enc_ctx || !fh->dec_ctx) { out_err = -EIO; return nullptr; }

  if (EVP_EncryptInit_ex(fh->enc_ctx.get(), EVP_aes_256_gcm(),
                         nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(fh->enc_ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(::enc::NONCE_SIZE), nullptr) != 1) {
    out_err = -EIO; return nullptr;
  }

  if (EVP_DecryptInit_ex(fh->dec_ctx.get(), EVP_aes_256_gcm(),
                         nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(fh->dec_ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(::enc::NONCE_SIZE), nullptr) != 1) {
    out_err = -EIO; return nullptr;
  }

  util::enc::build_aad_prefix(fh->aad_prefix, h);
  out_err = 0;
  return fh;
}
// pread() wrapper to guarantee read exactly n bytes 
ssize_t full_pread(int fd, void* buf, size_t n, off_t offset) {
  auto* p = static_cast<uint8_t*>(buf);
  size_t done = 0;
  while (done < n) {
    ssize_t r = ::pread(fd, p + done, n - done, offset + static_cast<off_t>(done));
    if (r < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (r == 0) break; // EOF
    done += static_cast<size_t>(r);
  }
  return static_cast<ssize_t>(done);
}

// pwrite() wrapper to guarantee write exactly n bytes 
ssize_t full_pwrite(int fd, const void* buf, size_t n, off_t offset) {
  const auto* p = static_cast<const uint8_t*>(buf);
  size_t done = 0;
  while (done < n) {
    ssize_t w = ::pwrite(fd, p + done, n - done, offset + static_cast<off_t>(done));
    if (w < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (w == 0) return static_cast<ssize_t>(done);
    done += static_cast<size_t>(w);
  }
  return static_cast<ssize_t>(done);
}

int pread_exact(int fd, void *buf, size_t n, off_t off){
    const ssize_t r = full_pread(fd, buf, n, off);
    if (r < 0) return -errno;
    return static_cast<size_t>(r) == n ? 0 : -EIO;
}

int pwrite_exact(int fd, const void *buf, size_t n, off_t off){
    const ssize_t w = full_pwrite(fd, buf, n, off);
    if (w < 0) return -errno;
    return static_cast<size_t>(w) == n ? 0 : -EIO;
}

uint64_t chunk_index(uint64_t offset, size_t chunk_sz) {
  return offset / chunk_sz;
}

size_t chunk_off(uint64_t offset, size_t chunk_sz) {
  return static_cast<size_t>(offset % chunk_sz);
}

uint64_t cipher_chunk_off(uint64_t chunk_idx, size_t chunk_sz) {
  // Header || [ NONCE | CT | TAG ] * n
  return ::enc::HEADER_SIZE
       + chunk_idx * static_cast<uint64_t>(::enc::NONCE_SIZE + chunk_sz + ::enc::TAG_SIZE);
}

uint64_t cipher_tail_off(uint64_t chunk_idx, size_t plain_tail, size_t chunk_sz) {
  return cipher_chunk_off(chunk_idx, chunk_sz)
       + static_cast<uint64_t>(::enc::NONCE_SIZE + plain_tail + ::enc::TAG_SIZE);
}

// No longer calls fdatasync, too expensive!
int update_plain_len(int fd, uint64_t new_plain_len_host) {
  static_assert(::enc::HEADER_SIZE == 64,                          "Header size unexpected");
  static_assert(offsetof(::enc::Header, plain_len_be) == 56,       "plain_len offset mismatch");

  const off_t    off = static_cast<off_t>(offsetof(::enc::Header, plain_len_be));
  const uint64_t be  = util::enc::htobe_u64(new_plain_len_host);

  const ssize_t n = full_pwrite(fd, &be, sizeof(be), off);

  if (n < 0)
    return -errno;

  if (n != static_cast<ssize_t>(sizeof(be)))
      return -EIO;

  return 0;
}

// Split an absolute FUSE path into its components, rejecting "." and "..".
static std::vector<std::string> split_components(const char* path) {
  std::vector<std::string> out;
  const char* p = path;
  if (*p == '/') ++p;
  while (*p) {
    const char* start = p;
    while (*p && *p != '/') ++p;
    if (p > start) out.emplace_back(start, p - start);
    if (*p == '/') ++p;
  }
  return out;
}

int walk_parent(int rootfd, const char* path, util::parent_path& out) {
  if (!path || !*path) return -EINVAL;

  auto parts = split_components(path);

  // Reject path traversal components.
  for (const auto& s : parts)
    if (s == "." || s == ".." || s.empty()) return -EINVAL;

  // Duplicate rootfd so we can walk without consuming it.
  int raw = ::dup(rootfd);
  if (raw == -1) return -errno;
  util::unique_fd dirfd{raw};

  // Descend through all but the last component.
  for (size_t i = 0; i + 1 < parts.size(); ++i) {
    int next = ::openat(dirfd.get(), parts[i].c_str(),
                        O_NOFOLLOW | O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (next == -1) return -errno;
    dirfd.reset(next); // closes previous, adopts new
  }

  out.dirfd = std::move(dirfd);
  out.leaf  = parts.empty() ? std::string{} : parts.back();
  return 0;
}

// Safe leaf opener for dirfd-based traversal
util::unique_fd leaf_nofollow(int dirfd, const char* name, int oflags) {
  const char* n = (name && *name) ? name : ".";
  return util::unique_fd{::openat(dirfd, n, oflags | O_CLOEXEC | O_NOFOLLOW)};
}

} // namespace util::fs


// ────────────────────────────────────────────────────────────────────────────
// util::enc
// ────────────────────────────────────────────────────────────────────────────
namespace util::enc {

// Random filler wrapper to guarantee full buffer is filled
int fill_rand(void* p, size_t n) {
  auto* out = static_cast<uint8_t*>(p);
  size_t off = 0;
  while (off < n) {
    ssize_t m = ::getrandom(out + off, n - off, 0);
    if (m < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    off += static_cast<size_t>(m);
  }
  return 0;
}

uint64_t htobe_u64(uint64_t x) noexcept {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  return __builtin_bswap64(x);
#else
  return x;
#endif
}

uint32_t htobe_u32(uint32_t x) noexcept {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  return __builtin_bswap32(x);
#else
  return x;
#endif
}

uint64_t be64toh_u64(uint64_t x) noexcept {
  return htobe_u64(x); // self-inverse
}

// AAD[40] layout:
// magic[8] || be32(version)[4] || be32(chunk_sz)[4] || salt[16] || be64(chunk_idx)[8]
void build_aad(std::span<uint8_t, ::enc::AAD_PREFIX_LEN + 8> out, 
               const std::array<uint8_t,
               ::enc::AAD_PREFIX_LEN>& prefix, uint64_t chunk_idx) noexcept {
  std::memcpy(out.data(), prefix.data(), ::enc::AAD_PREFIX_LEN);
  // chunk_idx in big-endian (canonical counter encoding)
  for (int i = 0; i < 8; ++i)
    out[::enc::AAD_PREFIX_LEN + i] = static_cast<uint8_t>(chunk_idx >> (56 - 8 * i));
}

int load_master_key_from_file(const char* path,
                              std::array<uint8_t, ::enc::KEY_SIZE>& out) {
  // Open with O_NOFOLLOW to refuse symlinks — a symlink attack could
  // redirect to a different key if the keyfile path is user-controlled.
  int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd == -1) {
    std::fprintf(stderr, "[leichfs] cannot open keyfile '%s': %s\n",
                 path, std::strerror(errno));
    return -1;
  }

  // Enforce strict permissions: keyfile must be owner-read-only (0400 or 0600).
  struct stat st{};
  if (::fstat(fd, &st) == -1 || !S_ISREG(st.st_mode)) {
    std::fprintf(stderr, "[leichfs] keyfile '%s' is not a regular file\n", path);
    ::close(fd); return -1;
  }
  if (st.st_mode & (S_IRWXG | S_IRWXO)) {
    std::fprintf(stderr,
        "[leichfs] keyfile '%s' is group/world readable — refusing (chmod 400)\n",
        path);
    ::close(fd); return -1;
  }

  // Try reading 64 hex chars first, fall back to 32 raw bytes.
  uint8_t buf[65]{};
  ssize_t n = ::read(fd, buf, sizeof(buf));
  ::close(fd);

  if (n == ::enc::KEY_SIZE) {
    // Raw binary key.
    std::memcpy(out.data(), buf, ::enc::KEY_SIZE);
    OPENSSL_cleanse(buf, sizeof(buf));
    return 0;
  }

  // Strip optional trailing newline.
  if (n == ::enc::KEY_SIZE * 2 + 1 && buf[n - 1] == '\n') --n;

  if (n == ::enc::KEY_SIZE * 2) {
    auto hex2nibble = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return 10 + c - 'a';
      if (c >= 'A' && c <= 'F') return 10 + c - 'A';
      return -1;
    };
    for (size_t i = 0; i < ::enc::KEY_SIZE; ++i) {
      int hi = hex2nibble(static_cast<char>(buf[2 * i]));
      int lo = hex2nibble(static_cast<char>(buf[2 * i + 1]));
      if (hi < 0 || lo < 0) {
        std::fprintf(stderr, "[leichfs] keyfile: invalid hex char\n");
        OPENSSL_cleanse(buf, sizeof(buf));
        return -1;
      }
      out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    OPENSSL_cleanse(buf, sizeof(buf));
    return 0;
  }

  std::fprintf(stderr,
      "[leichfs] keyfile must be 32 raw bytes or 64 hex chars (got %zd bytes)\n", n);
  OPENSSL_cleanse(buf, sizeof(buf));
  return -1;
}

int build_nonce(uint8_t nonce[::enc::NONCE_SIZE], uint64_t chunk_idx) noexcept {
  // nonce = random[8] || be32(chunk_idx)
  if (chunk_idx > UINT32_MAX) return -1;
  if (fill_rand(nonce, 8) != 0) return -1;
  const uint32_t idx32 = static_cast<uint32_t>(chunk_idx);
  nonce[8]  = static_cast<uint8_t>(idx32 >> 24);
  nonce[9]  = static_cast<uint8_t>(idx32 >> 16);
  nonce[10] = static_cast<uint8_t>(idx32 >>  8);
  nonce[11] = static_cast<uint8_t>(idx32);
  return 0;
}

void build_aad_prefix(std::array<uint8_t, ::enc::AAD_PREFIX_LEN>& out,
                      const ::enc::Header& h) noexcept {
  // AAD prefix layout:
  // magic[8] || le32(version) as BE32 || le32(chunk_sz) as BE32 || salt[SALT_SIZE]
  std::memcpy(out.data(), h.magic, 8);
  const uint32_t v_be  = htobe_u32(h.version);
  const uint32_t sz_be = htobe_u32(h.chunk_sz);
  std::memcpy(out.data() +  8, &v_be,  4);
  std::memcpy(out.data() + 12, &sz_be, 4);
  std::memcpy(out.data() + 16, h.salt, ::enc::SALT_SIZE);
}

} // namespace util::enc
