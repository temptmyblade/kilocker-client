"""Incremental HTTP/1.1 response framing: knows where a response ends so a
connection can carry the next request, and passes body bytes through
unchanged (chunked framing included) so streaming (SSE) works as is.
Interim 1xx responses are skipped: `head` is always the final response's."""


class ResponseParser:
    def __init__(self, method="POST"):
        self.method = method
        self.buf = bytearray()
        self.head = None            # (status:int, reason:str, [(name, value)], raw bytes)
        self.done = False
        self.keep_alive = True
        self._mode = None           # "length" | "chunked" | "close" | "none"
        self._left = 0
        self._chunk_state = "size"  # size | data | data_crlf | trailer

    def feed(self, data):
        """Returns (head_or_None, body_bytes) produced by this piece of data."""
        self.buf += data
        head = None
        if self.head is None:
            while True:
                i = self.buf.find(b"\r\n\r\n")
                if i < 0:
                    if len(self.buf) > 65536:
                        raise ValueError("response head too large")
                    return None, b""
                raw = bytes(self.buf[:i + 4])
                del self.buf[:i + 4]
                lines = raw.decode("latin-1").split("\r\n")
                parts = lines[0].split(" ", 2)
                status = int(parts[1])
                # An interim response (100 Continue, 103 Early Hints) is not the response: the final head is
                # still to come, maybe in this same piece. It is dropped, never counted or passed on.
                if not 100 <= status < 200:
                    break
            headers = []
            for ln in lines[1:]:
                if ln:
                    k, v = ln.split(":", 1)
                    headers.append((k.strip(), v.strip()))
            low = {k.lower(): v for k, v in headers}
            if low.get("connection", "").lower() == "close" or lines[0].startswith("HTTP/1.0"):
                self.keep_alive = False
            if self.method == "HEAD" or status in (204, 304):
                self._mode = "none"
            elif "chunked" in low.get("transfer-encoding", "").lower():
                self._mode = "chunked"
            elif "content-length" in low:
                self._mode, self._left = "length", int(low["content-length"])
            else:
                self._mode, self.keep_alive = "close", False
            self.head = head = (status, parts[2] if len(parts) > 2 else "", headers, raw)
            if self._mode == "none" or (self._mode == "length" and self._left == 0):
                self.done = True
        out = bytes(self.buf)
        self.buf.clear()
        if self.done:
            return head, b""
        if self._mode == "length":
            out = out[:self._left]
            self._left -= len(out)
            self.done = self._left == 0
        elif self._mode == "chunked":
            self._scan_chunked(out)
        return head, out

    def eof(self):
        """The connection ended. Returns True if that ended the response cleanly."""
        if self._mode == "close" and self.head is not None:
            self.done = True
        self.keep_alive = False
        return self.done

    def _scan_chunked(self, data):
        self._pending = getattr(self, "_pending", b"") + data
        p = self._pending
        while p:
            if self._chunk_state == "size":
                i = p.find(b"\r\n")
                if i < 0:
                    break
                size = int(p[:i].split(b";")[0].strip() or b"0", 16)
                p = p[i + 2:]
                if size == 0:
                    self._chunk_state = "trailer"
                else:
                    self._left, self._chunk_state = size, "data"
            elif self._chunk_state == "data":
                n = min(self._left, len(p))
                p, self._left = p[n:], self._left - n
                if self._left == 0:
                    self._chunk_state = "data_crlf"
            elif self._chunk_state == "data_crlf":
                if len(p) < 2:
                    break
                p, self._chunk_state = p[2:], "size"
            elif self._chunk_state == "trailer":
                i = p.find(b"\r\n")
                if i < 0:
                    break
                line, p = p[:i], p[i + 2:]
                if line == b"":
                    self.done = True
                    p = b""
                    break
        self._pending = p
