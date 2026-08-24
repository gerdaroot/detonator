#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
/* ordinary program: read a normal file, print, exit */
int main(void){
    int fd = open("/etc/hostname", O_RDONLY);
    char buf[128]; if(fd>=0){ ssize_t n=read(fd,buf,sizeof buf); (void)n; close(fd); }
    printf("hello from benign\n");
    return 0;
}
