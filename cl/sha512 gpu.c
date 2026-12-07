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

void run_sha512_gpu_only(void) {
    const char charset[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    const int base = 36;
    const char* test_passwords[] = { "z9x", "z9x1", "z9x1a" };
    // Заранее вычисленные эталонные SHA-512 хэши для z9x, z9x1 и z9x1a
    const uint64_t target_hashes[3][8] = {
        { 0x89f6972706b35361ULL, 0x837f27a15880d22cULL, 0x6280d7e102f8b0cfULL, 0x604f09a4e1326f06ULL,
          0x127816f5a38b96a6ULL, 0x7b96b963d586e180ULL, 0x3b8c9d75a8e4166fULL, 0x064f609003b9719fULL },
        { 0xe5c7dc2420222243ULL, 0x7cb2bd485f12ec62ULL, 0x02c3e1a047f6f794ULL, 0x77801c44f213e785ULL,
          0xe792ba18483ae1d6ULL, 0x61e774293c9b1bf8ULL, 0xa47f407b7426383bULL, 0x2b9c30f4d609f869ULL },
        { 0x7c8e50596809823cULL, 0x3894b211a849059fULL, 0x16807789d75f6544ULL, 0x859079025f6d108cULL,
          0x633900b31870c7c7ULL, 0x69c77026d51200f0ULL, 0x88378f9860582722ULL, 0x71092488c1b6a15cULL }
    };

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

        uint64_t not_found = UINT64_MAX;
        clEnqueueWriteBuffer(queue, d_target, CL_TRUE, 0, sizeof(uint64_t) * 8, target_hashes[t], 0, NULL, NULL);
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
