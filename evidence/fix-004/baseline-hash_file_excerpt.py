

def hash_file(path, limit=1024*1024*1024):
    """Read an explicitly prequalified nonsecret file, no launch, no symlink leaf."""
    c.require(path.is_absolute() and path.resolve(strict=True) == path, 'noncanonical input')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        def ident(x):
            return (x.st_dev, x.st_ino, x.st_mode, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
        c.require(stat.S_ISREG(st.st_mode) and 0 <= st.st_size <= limit and not st.st_mode & 0o022,
                  'unsafe bound input')
        h = hashlib.sha256()
        remaining = st.st_size
        while remaining:
            data = os.read(fd, min(remaining, 1024*1024))
            c.require(bool(data), 'input shortened')
            h.update(data)
            remaining -= len(data)
        c.require(not os.read(fd, 1) and ident(st) == ident(os.fstat(fd)) == ident(path.lstat()), 'input drift')
        return h.hexdigest()
    finally:
        os.close(fd)

