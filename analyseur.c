#include <stdio.h>
#include <string.h>

static int extraire_ip(const char *ligne, char *ip){
    if(ligne == 0 || ip ==0){
        return -1;
    }

    if(strstr(ligne,"Failled password")== NULL ){
        return 0;
    }




}