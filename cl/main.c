#include "1.h"

double get_time_sec(void) {
    LARGE_INTEGER freq, counter;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart / (double)freq.QuadPart;
}

cl_kernel build_opencl_kernel(const char* source, const char* kernel_name,
    cl_context* out_ctx, cl_command_queue* out_queue, cl_program* out_prog) {
    cl_platform_id platform;
    cl_device_id device;
    clGetPlatformIDs(1, &platform, NULL);
    clGetDeviceIDs(platform, CL_DEVICE_TYPE_GPU, 1, &device, NULL);

    *out_ctx = clCreateContext(NULL, 1, &device, NULL, NULL, NULL);
    *out_queue = clCreateCommandQueue(*out_ctx, device, 0, NULL);
    *out_prog = clCreateProgramWithSource(*out_ctx, 1, &source, NULL, NULL);

    if (clBuildProgram(*out_prog, 1, &device, NULL, NULL, NULL) != CL_SUCCESS) {
        char log[4096];
        clGetProgramBuildInfo(*out_prog, device, CL_PROGRAM_BUILD_LOG, sizeof(log), log, NULL);
        printf("OpenCL Build Error:\n%s\n", log);
        return NULL;
    }
    return clCreateKernel(*out_prog, kernel_name, NULL);
}

int main(void) {
    int choice = -1;
    while (choice != 0) {
        printf("1 - Matrix Rank (CPU)\n");
        printf("2 - Matrix Rank (GPU)\n");
        printf("3 - SHA-512 Bruteforce (CPU)\n");
        printf("4 - SHA-512 Bruteforce (GPU)\n");
        printf("0 - Exit\n");
        printf("Select option: ");

        if (scanf("%d", &choice) != 1) {
            while (getchar() != '\n');
            continue;
        }
        printf("\n");

        switch (choice) {
        case 1: run_matrix_cpu_only(); break;
        case 2: run_matrix_gpu_only(); break;
        case 3: run_sha512_cpu_only(); break;
        case 4: run_sha512_gpu_only(); break;
        case 0: break;
        default: printf("Invalid option.\n"); break;
        }
    }
    return 0;
}
