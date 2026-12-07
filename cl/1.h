#pragma once

#define _CRT_SECURE_NO_WARNINGS
#define CL_TARGET_OPENCL_VERSION 120

#include "C:/vcpkg/packages/opencl_x64-windows/include/CL/cl.h"
#pragma comment(lib, "C:/vcpkg/packages/opencl_x64-windows/lib/OpenCL.lib")

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <windows.h>

double get_time_sec(void);
void print_gpu_info(void);
cl_kernel build_opencl_kernel(const char* source, const char* kernel_name,
    cl_context* out_ctx, cl_command_queue* out_queue, cl_program* out_prog);

void run_matrix_cpu_only(void);
void run_matrix_gpu_only(void);
void run_sha512_cpu_only(void);
void run_sha512_gpu_only(void);