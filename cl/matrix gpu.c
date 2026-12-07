#include "1.h"

#define EPS 1e-9

static const char* matrix_kernel_source =
"#pragma OPENCL EXTENSION cl_khr_fp64 : enable\n"
"\n"
"__kernel void find_pivot_kernel(__global const double* A, const int n, const int start_row,\n"
"                                const int col, __global int* out_pivot_row, __global double* out_max_val) {\n"
"    int best_row = start_row;\n"
"    double max_v = fabs(A[start_row * n + col]);\n"
"    for (int r = start_row + 1; r < n; r++) {\n"
"        double v = fabs(A[r * n + col]);\n"
"        if (v > max_v) {\n"
"            max_v = v;\n"
"            best_row = r;\n"
"        }\n"
"    }\n"
"    *out_pivot_row = best_row;\n"
"    *out_max_val = max_v;\n"
"}\n"
"\n"
"__kernel void swap_rows_kernel(__global double* A, const int n, const int r1, const int r2, const int start_col) {\n"
"    int c = get_global_id(0) + start_col;\n"
"    if (c < n) {\n"
"        double tmp = A[r1 * n + c];\n"
"        A[r1 * n + c] = A[r2 * n + c];\n"
"        A[r2 * n + c] = tmp;\n"
"    }\n"
"}\n"
"\n"
"__kernel void eliminate_kernel(__global double* A, const int n, const int pivot_row, const int col) {\n"
"    int c = get_global_id(0) + col + 1;\n"
"    int r = get_global_id(1) + pivot_row + 1;\n"
"    if (r < n && c < n) {\n"
"        double pivot_val = A[pivot_row * n + col];\n"
"        double factor = A[r * n + col] / pivot_val;\n"
"        A[r * n + c] -= factor * A[pivot_row * n + c];\n"
"    }\n"
"}\n"
"\n"
"__kernel void zero_col_kernel(__global double* A, const int n, const int pivot_row, const int col) {\n"
"    int r = get_global_id(0) + pivot_row + 1;\n"
"    if (r < n) {\n"
"        A[r * n + col] = 0.0;\n"
"    }\n"
"}\n";

static double* generate_matrix_gpu_test(int n, int target_rank) {
    double* U = (double*)malloc((size_t)n * target_rank * sizeof(double));
    double* V = (double*)malloc((size_t)target_rank * n * sizeof(double));
    double* A = (double*)calloc((size_t)n * n, sizeof(double));

    srand(42);
    for (int i = 0; i < n * target_rank; i++) U[i] = ((double)rand() / RAND_MAX) * 2.0 - 1.0;
    for (int i = 0; i < target_rank * n; i++) V[i] = ((double)rand() / RAND_MAX) * 2.0 - 1.0;

    for (int i = 0; i < n; i++) {
        for (int k = 0; k < target_rank; k++) {
            double u_ik = U[i * target_rank + k];
            for (int j = 0; j < n; j++) {
                A[i * n + j] += u_ik * V[k * n + j];
            }
        }
    }
    free(U);
    free(V);
    return A;
}

static int matrix_rank_gpu(const double* host_A, int n, cl_context ctx, cl_command_queue queue,
    cl_kernel k_pivot, cl_kernel k_swap, cl_kernel k_elim, cl_kernel k_zero) {
    size_t bytes = (size_t)n * n * sizeof(double);
    cl_mem d_A = clCreateBuffer(ctx, CL_MEM_READ_WRITE | CL_MEM_COPY_HOST_PTR, bytes, (void*)host_A, NULL);
    cl_mem d_pivot_row = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, sizeof(int), NULL, NULL);
    cl_mem d_max_val = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, sizeof(double), NULL, NULL);

    int rank = 0;
    for (int col = 0; col < n && rank < n; col++) {
        clSetKernelArg(k_pivot, 0, sizeof(cl_mem), &d_A);
        clSetKernelArg(k_pivot, 1, sizeof(int), &n);
        clSetKernelArg(k_pivot, 2, sizeof(int), &rank);
        clSetKernelArg(k_pivot, 3, sizeof(int), &col);
        clSetKernelArg(k_pivot, 4, sizeof(cl_mem), &d_pivot_row);
        clSetKernelArg(k_pivot, 5, sizeof(cl_mem), &d_max_val);

        size_t one = 1;
        clEnqueueNDRangeKernel(queue, k_pivot, 1, NULL, &one, &one, 0, NULL, NULL);

        int pivot_row = rank;
        double max_val = 0.0;
        clEnqueueReadBuffer(queue, d_pivot_row, CL_TRUE, 0, sizeof(int), &pivot_row, 0, NULL, NULL);
        clEnqueueReadBuffer(queue, d_max_val, CL_TRUE, 0, sizeof(double), &max_val, 0, NULL, NULL);

        if (max_val < EPS) continue;

        if (pivot_row != rank) {
            clSetKernelArg(k_swap, 0, sizeof(cl_mem), &d_A);
            clSetKernelArg(k_swap, 1, sizeof(int), &n);
            clSetKernelArg(k_swap, 2, sizeof(int), &rank);
            clSetKernelArg(k_swap, 3, sizeof(int), &pivot_row);
            clSetKernelArg(k_swap, 4, sizeof(int), &col);
            size_t swap_len = (size_t)(n - col);
            clEnqueueNDRangeKernel(queue, k_swap, 1, NULL, &swap_len, NULL, 0, NULL, NULL);
        }

        int rem_cols = n - (col + 1);
        int rem_rows = n - (rank + 1);
        if (rem_cols > 0 && rem_rows > 0) {
            clSetKernelArg(k_elim, 0, sizeof(cl_mem), &d_A);
            clSetKernelArg(k_elim, 1, sizeof(int), &n);
            clSetKernelArg(k_elim, 2, sizeof(int), &rank);
            clSetKernelArg(k_elim, 3, sizeof(int), &col);

            size_t local_2d[2] = { 16, 16 };
            size_t global_2d[2] = {
                ((rem_cols + 15) / 16) * 16,
                ((rem_rows + 15) / 16) * 16
            };
            clEnqueueNDRangeKernel(queue, k_elim, 2, NULL, global_2d, local_2d, 0, NULL, NULL);

            clSetKernelArg(k_zero, 0, sizeof(cl_mem), &d_A);
            clSetKernelArg(k_zero, 1, sizeof(int), &n);
            clSetKernelArg(k_zero, 2, sizeof(int), &rank);
            clSetKernelArg(k_zero, 3, sizeof(int), &col);
            size_t zero_len = (size_t)rem_rows;
            clEnqueueNDRangeKernel(queue, k_zero, 1, NULL, &zero_len, NULL, 0, NULL, NULL);
        }
        rank++;
    }

    clFinish(queue);
    clReleaseMemObject(d_A);
    clReleaseMemObject(d_pivot_row);
    clReleaseMemObject(d_max_val);
    return rank;
}

void run_matrix_gpu_only(void) {
    cl_context ctx;
    cl_command_queue queue;
    cl_program prog;
    cl_kernel k_pivot = build_opencl_kernel(matrix_kernel_source, "find_pivot_kernel", &ctx, &queue, &prog);
    if (!k_pivot) return;

    cl_kernel k_swap = clCreateKernel(prog, "swap_rows_kernel", NULL);
    cl_kernel k_elim = clCreateKernel(prog, "eliminate_kernel", NULL);
    cl_kernel k_zero = clCreateKernel(prog, "zero_col_kernel", NULL);

    int sizes[] = { 256, 512, 1024, 2048 };
    printf("Size        | Expected | GPU Rank | GPU Time (s)\n");
    printf("------------+----------+----------+-------------\n");

    for (int s = 0; s < 4; s++) {
        int n = sizes[s];
        int expected_rank = n / 2;
        double* A = generate_matrix_gpu_test(n, expected_rank);

        double t_start = get_time_sec();
        int gpu_rank = matrix_rank_gpu(A, n, ctx, queue, k_pivot, k_swap, k_elim, k_zero);
        double t_end = get_time_sec();

        printf("%4d x %-4d | %8d | %8d | %12.4f\n",
            n, n, expected_rank, gpu_rank, t_end - t_start);
        free(A);
    }

    clReleaseKernel(k_pivot);
    clReleaseKernel(k_swap);
    clReleaseKernel(k_elim);
    clReleaseKernel(k_zero);
    clReleaseProgram(prog);
    clReleaseCommandQueue(queue);
    clReleaseContext(ctx);
}
