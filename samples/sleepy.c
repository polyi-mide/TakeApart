#include <stdio.h>
#include <windows.h>

int main(void) {
    int i = 0;
    for (;;) {
        printf("tick %d\n", i++);
        fflush(stdout);
        Sleep(400);
    }
    return 0;
}
