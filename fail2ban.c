#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>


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

    
    

    int n = sscanf(p + 5 , "%15[0-9.]" , ip);
    if(n == 1){
        return 1;// on a trouvé une IP
    }
    return 0;// on n'a pas trouvé d'IP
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
    // Copie l'IP dans la case libre, sans dépasser la taille du tableau (16 octets).
    snprintf(l->data[l->taille].ip, sizeof l->data[l->taille].ip, "%s", ip);
    l->data[l->taille].compteur = 1;
    l->taille++;

    // 0 signale que l'ajout ou la mise à jour a réussi.
    return 0;
}


static int comparer(const void *a, const void *b){
    const struct IP *x = (const struct IP *)a;
    const struct IP *y = (const struct IP *)b;

    if(x ->compteur < y->compteur){
        return 1;
    }
    return 0;
}



int main(int argc, char *argv[]){

    // argc compte les arguments, y compris le nom du programme : il faut au moins un argument fourni.
    if(argc <2){
        // Affiche la syntaxe attendue ; argv[0] est le nom du programme.
        fprintf(stderr, "Usage: %s <fichier_log>\n", argv[0]);
        // Arrête le programme avec un code d'erreur.
        return 1;
    }

    // strtol y placera l'adresse du premier caractère qui n'a pas été converti.
    char *endptr;
    // Réinitialise errno pour détecter une erreur de conversion causée par strtol.
    errno = 0;
    // Convertit argv[1] en entier long, en base 10.
    long val = strtol(argv[1], &endptr, 10);

    // Refuse un dépassement de long, des caractères restants ou un seuil négatif.
    if(errno == ERANGE || *endptr != '\0' || val < 0){
        // Signale que l'argument fourni n'est pas un seuil valide.
        fprintf(stderr, "Erreur: argument invalide\n");
        // Arrête le programme avec un code d'erreur.
        return 1;
    }
    // Convertit le seuil validé en int pour le reste du programme.
    int seuil = (int)val;




    FILE *out = fopen("auth.log" , "r");

    if(out == NULL){
        fprintf(stderr, "Erreur: impossible d'ouvrir auth.log\n");
        return 1;
    }

    struct Liste liste = {NULL, 0, 0}; // initialisation de la liste

    char ligne[200]; // ici je range une ligne lue
    char ip[16];  //ici je range l'IP extraite


    while (fgets(ligne , sizeof(ligne) , out) !=NULL)
    {
        if(extraire_ip(ligne , ip)== 1){
            printf("echec depuis %s\n", ip);
        }
    }
    
    qsort(liste.data, liste.taille, sizeof(struct IP), comparer);


    for(int i = 0 ; i < liste.taille ; i++){
        if(liste.data[i].compteur >= seuil){
            printf("%s : %d\n", liste.data[i].ip , liste.data[i].compteur);
        }
    }

    free(liste.data);// libère la mémoire allouée pour le tableau dynamique

    fclose(out);
}
