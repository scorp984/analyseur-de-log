#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct IP {
    char ip[16];     // "255.255.255.255" = 15 caractères + \0
    int compteur;
};

struct Liste {
    struct IP *data;
    int taille;      // nombre d'IP déjà notées
    int capacite;    // places disponibles avant realloc
};



static int extraire_ip(const char *ligne, char *ip){ 
    if(ligne == 0 || ip ==0){
        return -1;
    }

    if(strstr(ligne,"Failed password")== NULL ){
        return 0;
    }


    const char *p = strstr(ligne,"from ");
    if(p == NULL){
        return 0;
    }

    
    

    const char *n = sscanf(p , "%15[0-9]" , ip);
    if(n == 1){
        return -1;
    }else{
        return 0;
    }
}


//on cherche une ip dans la liste
static int chercher(struct  Liste *l,const char *ip)
{
    if(l == NULL || ip == NULL){
        return -1;
    }
    for(int i = 0 ; i < l->taille ; i++){
        if (strcmp(l->data[i].ip , ip)== 0){
            return i;
        }
    }
    return -1;
}

// on ajoute une echec pour cette ip
static int ajouter_echec(struct Liste *l, const char *ip)
{
    // -1 signale un argument invalide.
    if (l == NULL || ip == NULL) {
        return -1;
    }

    // Si l'IP est déjà présente, on compte ce nouvel échec.
    int i = chercher(l, ip);
    if (i >= 0) {
        l->data[i].compteur++;
        return 0;
    }

    // Si le tableau est plein, on double sa capacité (ou on l'initialise).
    if (l->taille == l->capacite) {
        int nouvelle_capacite = (l->capacite == 0) ? 4 : l->capacite * 2;
        // realloc peut déplacer le tableau ; garder l'ancien pointeur si ça échoue.
        struct IP *tmp = realloc(l->data, nouvelle_capacite * sizeof *tmp);
        if (tmp == NULL) {
            return -1;
        }

        l->data = tmp;
        l->capacite = nouvelle_capacite;
    }

    // Nouvelle IP : l'ajouter à la première case libre et démarrer son compteur à 1.
    snprintf(l->data[l->taille].ip, sizeof l->data[l->taille].ip, "%s", ip);
    l->data[l->taille].compteur = 1;
    l->taille++;

    // 0 signale que l'ajout ou la mise à jour a réussi.
    return 0;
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