#include <stdio.h>
#include <string.h>

static int extraire_ip(const char *ligne, char *ip){
    if(ligne == 0 || ip ==0){
        return -1;
    }

    if(strstr(ligne,"Failed password")== NULL ){
        return 0;
    }

    const char *p = strstr(ligne, "from");//trouve " from " dans la ligne et mets l'adresse dans un pointeur "p"
    if(strstr(ligne,"NULL")== NULL){
        return 0;
    }

    //lis l'IP juste après " from " (donc à p + 6)
    sscanf(p + 6 , "%15[0-9.]" , ip);//le 15 = taille de ip(16) -1 , %15[0-9.] veut dire : jusqu'à 15 caractères parmi les chiffres et le point
    if(sscanf ==1){//si on lis qu'elle que chose on renvoie 1
        return 1;
    }else{
        return 0;
    }
    
}


int main(void){
    FILE *f = fopen("auth.log" , "r");

    if(f == NULL){
        fprintf(stderr, "Erreur: impossible d'ouvrir auth.log\n");
        return 1;
    }

    char ligne[200]; // ici je range une ligne lue
    char ip[16];  //ici je range l'IP extraite


    while (fgets(ligne , sizeof(ligne) , f) !=NULL)
    {
        if(extraire_ip(ligne , ip)== 1){
            printf("echec depuis <ip>");
        }
    }
    

    fclose(f);
    return 0;
}