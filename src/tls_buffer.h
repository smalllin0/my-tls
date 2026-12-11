#ifndef _TLS_BUFFER_H_
#define _TLS_BUFFER_H_

#include <algorithm>   
#include <cstddef>
#include <cstdint>
#include <cstdlib>     
#include <cstring>    


/// @brief 块完成回调：data 里这段内存已经不再被本对象引用
/// @param ctx 调用方上下文
/// @param sent 实际被消费的字节数（正常完成时等于块长；被 Clear 丢弃时可能小于块长）
/// @note 与 my-asynctcp 的 CompeleteCb 是**同一类型**（函数指针签名一致），
using TlsChunkDoneCb = void (*)(void* ctx, size_t sent);


/// @brief 环形缓冲类，用于 BIO与TCP 桥接，作为密文发送缓冲
/// @note LWIP字节流由网络推送，而BIO是有字节限制的拉取
class ByteRing {
public:
    ByteRing() = default;
    ~ByteRing() { free(buf_); }

    ByteRing(const ByteRing&)            = delete;
    ByteRing& operator=(const ByteRing&) = delete;

    /// @brief 初始化，分配指定大小的缓冲区
    /// @note 允许重复调用：旧缓冲区先释放，避免 Init 两次造成泄漏。
    bool Init(size_t cap) {
        free(buf_);
        buf_ = nullptr;
        cap_ = 0;
        head_ = 0;
        size_ = 0;
        if (cap == 0) return false;
        buf_ = static_cast<uint8_t*>(malloc(cap));
        if (!buf_) return false;
        cap_ = cap;
        return true;
    }

    size_t Size() const { return size_; }
    size_t Capacity() const { return cap_; }
    bool   Empty() const { return size_ == 0; }

    /// @brief 指针是否落在本环的存储区内
    /// @note 先判 buf_ 与指针本身：cap_ 为 0 时 buf_ 是 nullptr，
    ///       对不相关指针做 `<` 比较是未定义行为（嵌入式上通常"能用"，但别依赖）。
    bool IsInRing(const void* p) const {
        if (!buf_ || !p) return false;
        const auto* q = static_cast<const uint8_t*>(p);
        return q >= buf_ && q < buf_ + cap_;
    }

    /// @brief 逻辑剩余空间（与"到物理末尾的距离"无关，绕回点不算障碍）
    size_t FreeSpace() const { return cap_ - size_; }

    /// @brief 取"从环内地址 p 起 off 字节处"的一段连续可读数据
    /// @param p   块在环内的起始地址（由 PushAll 的 PeekContiguousAt 给出）
    /// @param off 已消费量
    /// @param rem 该块剩余长度
    /// @param out 输出：本段起始地址
    /// @return 本段长度（不跨物理末尾）；p 不在环内时返回 0
    /// @note 这是"允许块跨绕回点"的关键：一个 copy 块在环里可能被切成
    ///       [pos..cap_) 和 [0..x) 两段，调用方按段消费即可，
    ///       不需要为了保持"单块物理连续"而浪费环尾的空间。
    ///       p 与 buf_ 同属一块分配，`p - buf_` 是合法指针差；
    ///       位置一律用整数取模算，避免 `p + off` 越界指针运算。
    size_t Segment(const uint8_t* p, size_t off, size_t rem,
                   const uint8_t*& out) const {
        if (!buf_ || cap_ == 0 || rem == 0 || !IsInRing(p)) return 0;
        const size_t pos = (static_cast<size_t>(p - buf_) + off) % cap_;
        out = buf_ + pos;
        return std::min(rem, cap_ - pos);
    }

    /// @brief 尝试将数据完整存入缓冲区
    /// @return 完整存入时返回true,否则数据不会存入
    bool PushAll(const void* src, size_t n) {
        if (!buf_ || n == 0) return n == 0;
        if (n > cap_ - size_) return false;
        Push(src, n);
        return true;
    }

    /// @brief 尽力将数据存入缓冲区
    /// @return 实际写入字节数
    size_t Push(const void* src, size_t n) {
        if (!buf_ || n == 0) return 0;
        size_t room = cap_ - size_;
        if (n > room) n = room;
        size_t tail = (head_ + size_) % cap_;
        size_t first = std::min(n, cap_ - tail);
        memcpy(buf_ + tail, src, first);
        if (n > first) memcpy(buf_, static_cast<const uint8_t*>(src) + first, n - first);
        size_ += n;
        return n;
    }

    /// @brief 尽力从缓冲区中拷贝指定大小的数据
    /// @return 实际拷贝的字节数
    size_t Peek(void* dst, size_t n) const {
        if (!buf_ || n == 0) return 0;
        if (n > size_) n = size_;
        size_t first = std::min(n, cap_ - head_);
        memcpy(dst, buf_ + head_, first);
        if (n > first) memcpy(static_cast<uint8_t*>(dst) + first, buf_, n - first);
        return n;
    }

    /// @brief 从缓冲区中获取一个最大为 n 的连续块
    /// @param dst 数据起始位置
    /// @return 是否还存在绕回的数据
    bool PeekContiguous(void*& dst, size_t& n) const {
        if (!buf_ || size_ == 0) {
            n = 0;
            dst = nullptr;
            return false;
        }
        dst = &buf_[head_];
        n = std::min(size_, cap_ - head_);

        return size_ > n;
    }

    /// @brief 从"相对读指针 off 处"取一段连续数据，不移动读指针
    /// @param off 相对 head_ 的偏移，要求 off < size_
    /// @param dst 数据起始位置
    /// @param n   该段的连续长度（已按有效数据量裁剪）
    /// @return 该段之后是否还有绕回的第二段
    /// @note 供"已提交但尚未确认"的区间使用：调用方自己维护 off，
    ///       直到对端确认后才用 Drop() 推进 head_。off 期间环的
    ///       tail 不会覆盖这段数据，因为 Push 只写 head_ + size_。
    bool PeekContiguousAt(size_t off, void*& dst, size_t& n) const {
        if (!buf_ || cap_ == 0 || off >= size_) {
            n = 0;
            dst = nullptr;
            return false;
        }
        const size_t pos = (head_ + off) % cap_;
        n = std::min(size_ - off, cap_ - pos);
        dst = &buf_[pos];

        return size_ - off > n;
    }

    /// @brief 丢弃指定大小的数据
    void Drop(size_t n) {
        if (cap_ == 0 || n == 0) return;
        if (n > size_) n = size_;
        head_ = (head_ + n) % cap_;
        size_ -= n;
    }

    /// @brief 尽力从缓冲区中拷贝指定大小的数据并丢弃
    size_t Pop(void* dst, size_t n) {
        size_t got = Peek(dst, n);
        Drop(got);
        return got;
    }

private:
    uint8_t* buf_{nullptr};     // 缓冲区指针
    size_t   cap_{0};           // 环形缓冲区容量
    size_t   head_{0};          // 读指针
    size_t   size_{0};          // 缓冲区数据大小
};


/// @brief 明文待发队列：copy + nocopy 两种入队语义混用一个 FIFO
/// 本类不加锁，调用方（TlsRecordEngine）已持有
/// record_engine_->Mtx()（recursive_mutex）。
class ChunkedBuffer {
public:
    ChunkedBuffer() = default;
    ~ChunkedBuffer() { Clear(); }

    ChunkedBuffer(const ChunkedBuffer&)            = delete;
    ChunkedBuffer& operator=(const ChunkedBuffer&) = delete;

    /// @brief 初始化
    /// @param cap copy 通道的字节容量（nocopy 不占用）
    bool Init(size_t cap) {
        head_  = 0;
        count_ = 0;
        for (auto& s : slots_) s = Chunk{};
        return ring_.Init(cap);
    }

    // ---------------- 状态查询 ----------------

    /// @brief 待发明文的总字节数（nocopy + copy）
    size_t Size() const {
        size_t total = 0;
        for (size_t i = 0; i < count_; ++i) {
            const Chunk& c = slots_[(head_ + i) % kMaxChunks];
            total += c.len - c.sent;
        }
        return total;
    }

    /// @brief copy 通道的字节容量
    size_t Capacity() const { return ring_.Capacity(); }
    /// @brief 块位总数
    static constexpr size_t ChunkCapacity() { return kMaxChunks; }

    bool Empty() const { return count_ == 0; }
    bool Full()  const { return count_ == kMaxChunks; }

    // ---------------- 入队 ----------------

    /// @brief copy 入队：数据拷进内部 ring_
    bool PushAll(const void* data, size_t len,
                 TlsChunkDoneCb cb = nullptr, void* ctx = nullptr) {
        if (!data) return len == 0;
        if (len == 0) return true;

        // 1. 尝试并入队尾的 copy 块
        if (count_ > 0) {
            Chunk& tail = slots_[(head_ + count_ - 1) % kMaxChunks];
            // a) 块内数据在 ring_ 里（即 copy 块）
            // b) 没有挂回调（挂了说明调用方在等这块完成，不能悄悄延长）
            // c) 环里还装得下，且合并后该块不会绕回自身
            //    （块长超过容量就等于圆弧自己压自己，(data,len) 再也描述不了它）
            if (ring_.IsInRing(tail.data) && 
                tail.cb == nullptr &&
                len <= ring_.FreeSpace() &&
                tail.len + len <= ring_.Capacity() && ring_.PushAll(data, len)) 
            {
                tail.len += len;   // 绕回，消费时按两段给
                return true;
            }
        }

        // 2. 新起一块
        if (count_ == kMaxChunks) return false;
        if (len > ring_.FreeSpace()) return false;

        const size_t off = ring_.Size();
        if (!ring_.PushAll(data, len)) return false;

        void*  p = nullptr;
        size_t n = 0;
        ring_.PeekContiguousAt(off, p, n);
        if (!p) return false;

        slots_[(head_ + count_) % kMaxChunks] =
            Chunk{static_cast<const uint8_t*>(p), len, 0, cb, ctx};
        ++count_;
        return true;
    }

    /// @brief nocopy 入队：只记录指针，不拷贝
    bool PushRef(const void* data, size_t len,
                 TlsChunkDoneCb cb = nullptr, void* ctx = nullptr) {
        if (!data) return len == 0;
        if (len == 0) return true;
        if (count_ == kMaxChunks) return false;
        if (ring_.IsInRing(data)) return false;

        slots_[(head_ + count_) % kMaxChunks] =
            Chunk{static_cast<const uint8_t*>(data), len, 0, cb, ctx};
        ++count_;
        return true;
    }

    // ---------------- 消费 ----------------

    /// @brief 取队首块的下一段连续数据（不消费）
    /// @param dst 本段起始地址；无可发送数据时为 nullptr
    /// @param n   本段长度（可能小于该块剩余量：copy 块跨了绕回点）
    /// @return true 表示本块这段之后还有第二段，调用方应继续 Peek 而不是换块
    bool PeekContiguous(void*& dst, size_t& n) const {
        dst = nullptr;
        n   = 0;
        if (count_ == 0) return false;
        const Chunk& c = slots_[head_];
        if (c.sent >= c.len) return false;     // 防御：正常流程下不会出现空块

        const size_t rem = c.len - c.sent;
        const uint8_t* seg = nullptr;
        const size_t seg_len = ring_.Segment(c.data, c.sent, rem, seg);
        if (seg_len == 0) {                    // nocopy 块：本身连续
            dst = const_cast<uint8_t*>(c.data + c.sent);
            n   = rem;
            return false;
        }
        dst = const_cast<uint8_t*>(seg);
        n   = seg_len;
        return seg_len < rem;
    }

    /// @brief 确认队首已消费 n 字节，推进游标并在块完成时回收块位
    /// @note 队首块是 copy 块时，同步从 ring_ 头部丢弃同样的字节数，
    ///       让环空间随消费即时释放，而不是等整块发完。
    ///       队首块必然是 ring_ 里最老的数据，所以 Drop 的顺序永远正确。
    void Drop(size_t n) {
        while (n > 0 && count_ > 0) {
            Chunk& c = slots_[head_];
            if (c.sent >= c.len) { PopFront(); continue; }

            const size_t take = std::min(n, c.len - c.sent);
            // 复制块的数据在 ring_ 内，消费多少就同步还多少环空间。
            // 用地址归属判断而非标志位：一块数据"是不是自己的"由所在区间决定，
            // 标志位一旦与实际情况脱节（忘记同步、聚合初始化漏填）就会静默错乱，
            // 而 IsInRing 永远不会给出与内存布局矛盾的结果。
            if (ring_.IsInRing(c.data)) ring_.Drop(take);
            c.sent += take;
            n      -= take;

            if (c.sent >= c.len) {
                // 先把回调参数取出来再摘除块位：cb 允许重入本对象，
                // 若在持块引用时回调，重入的 Push 可能覆盖 slots_[head_]。
                const TlsChunkDoneCb cb = c.cb;
                void* const          cx = c.ctx;
                const size_t         sd = c.sent;
                PopFront();
                if (cb) cb(cx, sd);
            }
        }
    }

    /// @brief 丢弃全部待发数据，逐块触发回调
    void Clear() {
        while (count_ > 0) {
            const Chunk& c = slots_[head_];
            const TlsChunkDoneCb cb = c.cb;
            void* const          cx = c.ctx;
            const size_t         sd = c.sent;
            PopFront();
            if (cb) cb(cx, sd);
        }
        ring_.Drop(ring_.Size());
    }

private:
    struct Chunk {
        const uint8_t* data{nullptr};   // 数据地址；落在 ring_ 内即为 copy 块（由 IsInRing 判定）
        size_t         len{0};          // 块总长
        size_t         sent{0};         // 已被上层取走的长度
        TlsChunkDoneCb cb{nullptr};     // 完成回调，可为空
        void*          ctx{nullptr};
    };

    void PopFront() {
        slots_[head_] = Chunk{};
        head_ = (head_ + 1) % kMaxChunks;
        --count_;
    }

    static constexpr size_t kMaxChunks = CONFIG_MYTLS_MAX_TX_CHUNKS;

    size_t     head_{0};        // 队首下标
    size_t     count_{0};       // 已用块数
    ByteRing   ring_{};         // copy 通道
    Chunk      slots_[kMaxChunks]{};
};

#endif /* _TLS_BUFFER_H_ */
