#include <stdio.h>
#include <string.h>

void process_input() {
    char buffer[256];
    char user_input[1024];

    printf("Enter your name: ");
    // VLN-016: Buffer Overflow Risk (gets)
    gets(user_input);

    // VLN-017: Buffer Overflow Risk (strcpy)
    strcpy(buffer, user_input);

    printf("Hello, %s!\n", buffer);
}

int main() {
    process_input();
    return 0;
}
