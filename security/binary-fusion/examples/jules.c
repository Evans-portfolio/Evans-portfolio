#include <stdio.h>

int jules_run(void)
{
    puts("What do they call it?");
    return 0;
}

#ifndef COMBINED_DEMO
int main(void)
{
    return jules_run();
}
#endif
