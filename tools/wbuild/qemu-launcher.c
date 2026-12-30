/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdlib.h>
#include <unistd.h>

/* `wbuild run qemu` 的入口：构建完成后 exec bash tools/wbuild/qemu.sh，
 * 由脚本按环境变量拼 QEMU 命令行（与旧 on_run 行为一致）。 */
int main(int argc, char **argv) {
    char **args = (char **)calloc((size_t)argc + 3, sizeof(char *));
    int i;

    if (args == NULL) {
        return 127;
    }
    args[0] = (char *)"bash";
    args[1] = (char *)"tools/wbuild/qemu.sh";
    for (i = 1; i < argc; i++) {
        args[i + 1] = argv[i];
    }
    execvp("bash", args);
    return 127;
}