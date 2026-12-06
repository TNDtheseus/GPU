#include "1.h"

#define EPS 1e-9

// Генератор квадратной матрицы N x N с заранее известным рангом target_rank
static double* generate_matrix_with_rank(int n, int target_rank) {
    double* U = (double*)malloc((size_t)n * target_rank * sizeof(double));
    double* V = (double*)malloc((size_t)target_rank * n * sizeof(double));
    double* A = (double*)calloc((size_t)n * n, sizeof(double));

    srand(42);
    for (int i = 0; i < n * target_rank; i++) U[i] = ((double)rand() / RAND_MAX) * 2.0 - 1.0;
    for (int i = 0; i < target_rank * n; i++) V[i] = ((double)rand() / RAND_MAX) * 2.0 - 1.0;

    // A = U * V гарантирует, что rank(A) == target_rank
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

// Нахождение ранга матрицы методом Гаусса на CPU
static int matrix_rank_cpu(double* A, int n) {
    int rank = 0;
    for (int col = 0; col < n && rank < n; col++) {
        // Поиск главного элемента по столбцу (partial pivoting)
        int pivot_row = rank;
        double max_val = fabs(A[rank * n + col]);
        for (int r = rank + 1; r < n; r++) {
            double val = fabs(A[r * n + col]);
            if (val > max_val) {
                max_val = val;
                pivot_row = r;
            }
        }

        if (max_val < EPS) continue;

        // Перестановка текущей строки и опорной строки
        if (pivot_row != rank) {
            for (int c = col; c < n; c++) {
                double tmp = A[rank * n + c];
                A[rank * n + c] = A[pivot_row * n + c];
                A[pivot_row * n + c] = tmp;
            }
        }

        // Обнуление элементов под ведущим элементом
        double pivot_val = A[rank * n + col];
        for (int r = rank + 1; r < n; r++) {
            double factor = A[r * n + col] / pivot_val;
            if (fabs(factor) > 0.0) {
                for (int c = col; c < n; c++) {
                    A[r * n + c] -= factor * A[rank * n + c];
                }
            }
        }
        rank++;
    }
    return rank;
}

void run_matrix_cpu_only(void) {
    int sizes[] = { 256, 512, 1024, 2048 };
    int num_sizes = 4;

    printf("Size        | Expected | CPU Rank | CPU Time (s)\n");
    printf("------------+----------+----------+-------------\n");

    for (int s = 0; s < num_sizes; s++) {
        int n = sizes[s];
        int expected_rank = n / 2;

        double* A = generate_matrix_with_rank(n, expected_rank);

        double t_start = get_time_sec();
        int cpu_rank = matrix_rank_cpu(A, n);
        double t_end = get_time_sec();

        printf("%4d x %-4d | %8d | %8d | %12.4f\n",
            n, n, expected_rank, cpu_rank, t_end - t_start);

        free(A);
    }
}
