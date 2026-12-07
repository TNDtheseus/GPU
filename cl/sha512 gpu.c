#include "1.h"

static const char* sha512_kernel_source =
"__constant ulong K[80] = {\n"
"    0x428a2f98d728ae22UL, 0x7137449123ef65cdUL, 0xb5c0fbcfec4d3b2fUL, 0xe9b5dba58189dbbcUL,\n"
"    0x3956c25bf348b538UL, 0x59f111f1b605d019UL, 0x923f82a4af194f9bUL, 0xab1c5ed5da6d8118UL,\n"
"    0xd807aa98a3030242UL, 0x12835b0145706fbeUL, 0x243185be4ee4b28cUL, 0x550c7dc3d5ffb4e2UL,\n"
"    0x72be5d74f27b896fUL, 0x80deb1fe3b1696b1UL, 0x9bdc06a725c71235UL, 0xc19bf174cf692694UL,\n"
"    0xe49b69c19ef14ad2UL, 0xefbe4786384f25e3UL, 0x0fc19dc68b8cd5b5UL, 0x240ca1cc77ac9c65UL,\n"
"    0x2de92c6f592b0275UL, 0x4a7484aa6ea6e483UL, 0x5cb0a9dcbd41fbd4UL, 0x76f988da831153b5UL,\n"
"    0x983e5152ee66dfabUL, 0xa831c66d2db43210UL, 0xb00327c898fb213fUL, 0xbf597fc7beef0ee4UL,\n"
"    0xc6e00bf33da88fc2UL, 0xd5a79147930aa725UL, 0x06ca6351e003826fUL, 0x142929670a0e6e70UL,\n"
"    0x27b70a8546d22ffcUL, 0x2e1b21385c26c926UL, 0x4d2c6dfc5ac42aedUL, 0x53380d139d95b3dfUL,\n"
"    0x650a73548baf63deUL, 0x766a0abb3c77b2a8UL, 0x81c2c92e47edaee6UL, 0x92722c851482353bUL,\n"
"    0xa2bfe8a14cf10364UL, 0xa81a664bbc423001UL, 0xc24b8b70d0f89791UL, 0xc76c51a30654be30UL,\n"
"    0xd192e819d6ef5218UL, 0xd69906245565a910UL, 0xf40e35855771202aUL, 0x106aa07032bbd1b8UL,\n"
"    0x19a4c116b8d2d0c8UL, 0x1e376c085141ab53UL, 0x2748774cdf8eeb99UL, 0x34b0bcb5e19b48a8UL,\n"
"    0x391c0cb3c5c95a63UL, 0x4ed8aa4ae3418acbUL, 0x5b9cca4f7763e373UL, 0x682e6ff3d6b2b8a3UL,\n"
"    0x748f82ee5defb2fcUL, 0x78a5636f43172f60UL, 0x84c87814a1f0ab72UL, 0x8cc702081a6439ecUL,\n"
"    0x90befffa23631e28UL, 0xa4506cebde82bde9UL, 0xbef9a3f7b2c67915UL, 0xc67178f2e372532bUL,\n"
"    0xca273eceea26619cUL, 0xd186b8c721c0c207UL, 0xeada7dd6cde0eb1eUL, 0xf57d4f7fee6ed178UL,\n"
"    0x06f067aa72176fbaUL, 0x0a637dc5a2c898a6UL, 0x113f9804bef90daeUL, 0x1b710b35131c471bUL,\n"
"    0x28db77f523047d84UL, 0x32caab7b40c72493UL, 0x3c9ebe0a15c9bebcUL, 0x431d67c49c100d4cUL,\n"
"    0x4cc5d4becb3e42b6UL, 0x597f299cfc657e2aUL, 0x5fcb6fab3ad6faecUL, 0x6c44198c4a475817UL\n"
"};\n"
"#define ROTR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))\n"
"#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))\n"
"#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))\n"
"#define EP0(x)       (ROTR64(x, 28) ^ ROTR64(x, 34) ^ ROTR64(x, 39))\n"
"#define EP1(x)       (ROTR64(x, 14) ^ ROTR64(x, 18) ^ ROTR64(x, 41))\n"
"#define SIG0(x)      (ROTR64(x, 1)  ^ ROTR64(x, 8)  ^ ((x) >> 7))\n"
"#define SIG1(x)      (ROTR64(x, 19) ^ ROTR64(x, 61) ^ ((x) >> 6))\n"
"\n"
"__kernel void sha512_bruteforce(\n"
"    const ulong total_combinations, const int pass_len,\n"
"    __constant const char* charset, const int base,\n"
"    __constant const ulong* target_hash, __global ulong* found_idx)\n"
"{\n"
"    ulong idx = get_global_id(0);\n"
"    if (idx >= total_combinations) return;\n"
"    uchar block[128];\n"
"    for (int i = 0; i < 128; i++) block[i] = 0;\n"
"    ulong tmp = idx;\n"
"    for (int pos = pass_len - 1; pos >= 0; pos--) {\n"
"        block[pos] = (uchar)charset[tmp % (ulong)base];\n"
"        tmp /= (ulong)base;\n"
"    }\n"
"    block[pass_len] = 0x80;\n"
"    ulong bit_len = (ulong)pass_len * 8UL;\n"
"    for (int i = 0; i < 8; i++) block[127 - i] = (uchar)(bit_len >> (i * 8));\n"
"    ulong w[80];\n"
"    for (int i = 0; i < 16; i++) {\n"
"        w[i] = ((ulong)block[i * 8] << 56) | ((ulong)block[i * 8 + 1] << 48) |\n"
"               ((ulong)block[i * 8 + 2] << 40) | ((ulong)block[i * 8 + 3] << 32) |\n"
"               ((ulong)block[i * 8 + 4] << 24) | ((ulong)block[i * 8 + 5] << 16) |\n"
"               ((ulong)block[i * 8 + 6] << 8)  | ((ulong)block[i * 8 + 7]);\n"
"    }\n"
"    for (int i = 16; i < 80; i++) w[i] = SIG1(w[i - 2]) + w[i - 7] + SIG0(w[i - 15]) + w[i - 16];\n"
"    ulong a = 0x6a09e667f3bcc908UL, b = 0xbb67ae8584caa73bUL;\n"
"    ulong c = 0x3c6ef372fe94f82bUL, d = 0xa54ff53a5f1d36f1UL;\n"
"    ulong e = 0x510e527fade682d1UL, f = 0x9b05688c2b3e6c1fUL;\n"
"    ulong g = 0x1f83d9abfb41bd6bUL, hh = 0x5be0cd19137e2179UL;\n"
"    for (int i = 0; i < 80; i++) {\n"
"        ulong t1 = hh + EP1(e) + CH(e, f, g) + K[i] + w[i];\n"
"        ulong t2 = EP0(a) + MAJ(a, b, c);\n"
"        hh = g; g = f; f = e; e = d + t1;\n"
"        d = c; c = b; b = a; a = t1 + t2;\n"
"    }\n"
"    if ((0x6a09e667f3bcc908UL + a) == target_hash[0] &&\n"
"        (0xbb67ae8584caa73bUL + b) == target_hash[1] &&\n"
"        (0x3c6ef372fe94f82bUL + c) == target_hash[2] &&\n"
"        (0xa54ff53a5f1d36f1UL + d) == target_hash[3] &&\n"
"        (0x510e527fade682d1UL + e) == target_hash[4] &&\n"
"        (0x9b05688c2b3e6c1fUL + f) == target_hash[5] &&\n"
"        (0x1f83d9abfb41bd6bUL + g) == target_hash[6] &&\n"
"        (0x5be0cd19137e2179UL + hh) == target_hash[7]) {\n"
"        *found_idx = idx;\n"
"    }\n"
"}\n";

static void compute_target_sha512(const char* str, uint64_t hash[8]) {
    const uint64_t K[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
    };
    uint64_t h[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    size_t len = strlen(str);
    uint8_t block[128] = { 0 };
    memcpy(block, str, len);
    block[len] = 0x80;
    uint64_t bit_len = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) block[127 - i] = (uint8_t)(bit_len >> (i * 8));

    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint64_t)block[i * 8] << 56) | ((uint64_t)block[i * 8 + 1] << 48) |
            ((uint64_t)block[i * 8 + 2] << 40) | ((uint64_t)block[i * 8 + 3] << 32) |
            ((uint64_t)block[i * 8 + 4] << 24) | ((uint64_t)block[i * 8 + 5] << 16) |
            ((uint64_t)block[i * 8 + 6] << 8) | ((uint64_t)block[i * 8 + 7]);
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s1 = ((w[i - 2] >> 19) | (w[i - 2] << 45)) ^ ((w[i - 2] >> 61) | (w[i - 2] << 3)) ^ (w[i - 2] >> 6);
        uint64_t s0 = ((w[i - 15] >> 1) | (w[i - 15] << 63)) ^ ((w[i - 15] >> 8) | (w[i - 15] << 56)) ^ (w[i - 15] >> 7);
        w[i] = s1 + w[i - 7] + s0 + w[i - 16];
    }
    uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t ep1 = ((e >> 14) | (e << 50)) ^ ((e >> 18) | (e << 46)) ^ ((e >> 41) | (e << 23));
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = hh + ep1 + ch + K[i] + w[i];
        uint64_t ep0 = ((a >> 28) | (a << 36)) ^ ((a >> 34) | (a << 30)) ^ ((a >> 39) | (a << 25));
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = ep0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    hash[0] = h[0] + a; hash[1] = h[1] + b; hash[2] = h[2] + c; hash[3] = h[3] + d;
    hash[4] = h[4] + e; hash[5] = h[5] + f; hash[6] = h[6] + g; hash[7] = h[7] + hh;
}

void run_sha512_gpu_only(void) {
    const char charset[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    const int base = 36;
    const char* test_passwords[] = { "z9x", "z9x1", "z9x1a" };

    cl_context ctx;
    cl_command_queue queue;
    cl_program prog;
    cl_kernel kernel = build_opencl_kernel(sha512_kernel_source, "sha512_bruteforce", &ctx, &queue, &prog);
    if (!kernel) return;

    cl_mem d_charset = clCreateBuffer(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, base, (void*)charset, NULL);
    cl_mem d_target = clCreateBuffer(ctx, CL_MEM_READ_ONLY, sizeof(uint64_t) * 8, NULL, NULL);
    cl_mem d_found = clCreateBuffer(ctx, CL_MEM_READ_WRITE, sizeof(uint64_t), NULL, NULL);

    printf("Len | Combinations | GPU Time (s) | Found Password\n");
    printf("----+--------------+--------------+---------------\n");

    for (int t = 0; t < 3; t++) {
        int pass_len = (int)strlen(test_passwords[t]);
        uint64_t total = 1;
        for (int i = 0; i < pass_len; i++) total *= base;

        uint64_t current_target[8];
        compute_target_sha512(test_passwords[t], current_target);

        uint64_t not_found = UINT64_MAX;
        clEnqueueWriteBuffer(queue, d_target, CL_TRUE, 0, sizeof(uint64_t) * 8, current_target, 0, NULL, NULL);
        clEnqueueWriteBuffer(queue, d_found, CL_TRUE, 0, sizeof(uint64_t), &not_found, 0, NULL, NULL);

        clSetKernelArg(kernel, 0, sizeof(uint64_t), &total);
        clSetKernelArg(kernel, 1, sizeof(int), &pass_len);
        clSetKernelArg(kernel, 2, sizeof(cl_mem), &d_charset);
        clSetKernelArg(kernel, 3, sizeof(int), &base);
        clSetKernelArg(kernel, 4, sizeof(cl_mem), &d_target);
        clSetKernelArg(kernel, 5, sizeof(cl_mem), &d_found);

        size_t local_size = 256;
        size_t global_size = ((total + local_size - 1) / local_size) * local_size;

        double t_start = get_time_sec();
        clEnqueueNDRangeKernel(queue, kernel, 1, NULL, &global_size, &local_size, 0, NULL, NULL);
        clFinish(queue);
        double t_end = get_time_sec();

        uint64_t found_idx = UINT64_MAX;
        clEnqueueReadBuffer(queue, d_found, CL_TRUE, 0, sizeof(uint64_t), &found_idx, 0, NULL, NULL);

        char cand[16] = { 0 };
        if (found_idx != UINT64_MAX) {
            uint64_t tmp = found_idx;
            for (int pos = pass_len - 1; pos >= 0; pos--) {
                cand[pos] = charset[tmp % base];
                tmp /= base;
            }
        }
        printf(" %d  | %12llu | %12.4f | %s\n", pass_len, total, t_end - t_start, cand);
    }

    clReleaseMemObject(d_charset);
    clReleaseMemObject(d_target);
    clReleaseMemObject(d_found);
    clReleaseKernel(kernel);
    clReleaseProgram(prog);
    clReleaseCommandQueue(queue);
    clReleaseContext(ctx);
}
