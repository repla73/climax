#define _GNU_SOURCE
/* Unprivileged, package-relative facade. No shell, installer privilege or daemon. */
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    char image[PATH_MAX], python[PATH_MAX], facade[PATH_MAX];
    ssize_t size = readlink("/proc/self/exe", image, sizeof(image)-1);
    if (size <= 0 || size >= (ssize_t)sizeof(image)-1) return 126;
    image[size] = 0;
    char *name = strrchr(image, '/');
    if (!name || strcmp(name, "/climax")) return 126;
    *name = 0; name = strrchr(image, '/');
    if (!name || strcmp(name, "/bin")) return 126;
    *name = 0;
    if (snprintf(python,sizeof(python),"%s/runtime/python/bin/python3.13",image) >= (int)sizeof(python)
        || snprintf(facade,sizeof(facade),"%s/facade.py",image) >= (int)sizeof(facade)) return 126;
    char **args = calloc((size_t)argc + 5, sizeof(char *));
    if (!args) return 126;
    args[0]=python;args[1]="-I";args[2]="-B";args[3]=facade;
    for(int i=1;i<argc;i++) args[i+3]=argv[i];
    /* Python isolated mode rejects ambient PYTHONPATH/user site/customization. */
    execv(python,args);
    perror("CLImax private runtime unavailable");free(args);return 126;
}
