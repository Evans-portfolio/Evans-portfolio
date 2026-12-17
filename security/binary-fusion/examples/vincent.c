#include <stdio.h>

int vincent_run(void)
{
    puts("They call it a Royale with Cheese.");
    return 0;
}

#ifndef COMBINED_DEMO
int main(void)
{
    return vincent_run();
}
#endif
