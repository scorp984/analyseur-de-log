#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>


struct IP {
    char ip[16];     // "255.255.255.255" = 15 caractères + \0
    int compteur;// compteur d'échecs pour cette IP
    int succes; // compteur de succès pour cette IP
};

struct Liste {
    struct IP *data;
    int taille;      // nombre d'IP déjà notées
    int capacite;    // places disponibles avant realloc
};

enum Type{EV_AUCUN, EV_ECHEC, EV_SUCCES};// type d'événement : aucun, échec ou succès

struct Evenement {
    enum Type type;
    char user[32];// ici je range le nom d'utilisateur
    char ip[16]; // ici je range l'IP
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
    l->data[l->taille].succes = 0;
    l->taille++;

    // 0 signale que l'ajout ou la mise à jour a réussi.
    return 0;
}


static int ajouter_succes(struct Liste *l, const char *ip)
{
    // -1 signale un argument invalide.
    if (l == NULL || ip == NULL) {
        return -1;
    }

    // Compte aussi les connexions réussies de cette IP.
    int i = chercher(l, ip);
    if (i >= 0) {
        l->data[i].succes++;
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

    // Nouvelle IP : aucun échec et un succès.
    // Copie l'IP dans la case libre, sans dépasser la taille du tableau (16 octets).
    snprintf(l->data[l->taille].ip, sizeof l->data[l->taille].ip, "%s", ip);
    l->data[l->taille].compteur = 0;
    l->data[l->taille].succes = 1;
    l->taille++;

    // 0 signale que l'ajout ou la mise à jour a réussi.
    return 0;
}


static int comparer(const void *a, const void *b){
    const struct IP *x = (const struct IP *)a;
    const struct IP *y = (const struct IP *)b;

    // Compare les compteurs pour trier par ordre décroissant.
    if(x->compteur > y->compteur){
        return -1;  
    }

    if(x->compteur < y->compteur){
        return 1;
    }
    return 0;
}





static int analyser_ligne(const char *ligne, struct Evenement *ev){
    
    
    if(ligne == NULL || ev == NULL){
        return -1;
    }

    ev->type = EV_AUCUN;
    ev->user[0] = '\0';
    ev->ip[0] = '\0';


    // Les événements Windows 4625 utilisent des champs différents des logs SSH.
    if (strstr(ligne, "EventID=4625") != NULL) {
        ev ->type = EV_ECHEC;
        const char *u = strstr(ligne, "AccountName=");
        const char *p = strstr(ligne, "SourceNetworkAddress=");
        if (u == NULL || p == NULL) {
            ev->type = EV_AUCUN;
            return 0;
        }
        u += strlen("AccountName=");
        p += strlen("SourceNetworkAddress=");
        if (sscanf(u, "%31[^;]", ev->user) != 1 ||
            sscanf(p, "%15[0-9.]", ev->ip) != 1) {
            ev->type = EV_AUCUN;
            return 0;
        }
        return 1;
    }

    // Détermine le type d'événement SSH.
    if (strstr(ligne, "Failed password") != NULL) {
        ev->type = EV_ECHEC;
    } else if (strstr(ligne, "Accepted password") != NULL) {
        ev ->type = EV_SUCCES;
    }else{
        return 0;
    }

     // Cherche le nom d'utilisateur après " for ".
    const char *u = strstr(ligne, " for ");
    if(u == NULL){
        ev-> type = EV_AUCUN;
        return 0;
    }

    u += strlen(" for ");


    // Ignore "invalid user" pour ne garder que le nom de compte.
    if (strncmp(u, "invalid user ", strlen("invalid user ")) == 0) {
        u += strlen("invalid user ");
    }


     // ici je lis le user, max 31 caractères pour user[32]
    if(sscanf(u, "%31s", ev->user) != 1){
        ev->type = EV_AUCUN;
        return 0;
    }


    // ici je cherche " from " et j'avance juste après, l'IP est là
    const char *p = strstr(ligne, " from ");
    if(p == NULL){
        ev->type = EV_AUCUN;
        return 0;
    }
    p += strlen(" from ");

    // ici je lis l'IP, max 15 caractères pour ip[16]
    if(sscanf(p, "%15[0-9.]", ev->ip) != 1){
        ev->type = EV_AUCUN;
        return 0;
    }

    // tout a été lu : la ligne est un événement valide
    return 1; // succès
}


int main(int argc, char *argv[]){

    // argc compte les arguments, y compris le nom du programme : il faut au moins un argument fourni.
    if(argc <2){
        // Affiche la syntaxe attendue ; argv[0] est le nom du programme.
        fprintf(stderr, "Usage: %s <seuil>\n", argv[0]);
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

    
    struct Evenement ev; // ici je range l'événement extrait de la ligne

    // Lecture du fichier ligne par ligne
    while (fgets(ligne , sizeof(ligne) , out) !=NULL)
    {
        if(analyser_ligne(ligne, &ev) == 1){// si la ligne est un événement valide
            
            printf("%s : utilisateur %s, IP %s\n",
                   ev.type == EV_ECHEC ? "ECHEC" : "SUCCES",// affiche le type d'événement, l'utilisateur et l'IP
                   ev.user, ev.ip);// affiche le type d'événement, l'utilisateur et l'IP

            if(ev.type == EV_ECHEC){// si c'est un échec, on ajoute l'IP à la liste
                if(ajouter_echec(&liste , ev.ip) == -1){// si l'ajout échoue, on affiche un message d'erreur et on libère la mémoire
                    fprintf(stderr, "Erreur: impossible d'ajouter l'IP %s\n", ev.ip);
                    fclose(out);// on ferme le fichier
                    free(liste.data);// on libère la mémoire allouée pour le tableau dynamique
                    return 1;
                }
            }
            else if(ev.type == EV_SUCCES){// si c'est un succès, on ajoute l'IP à la liste
                    if(ajouter_succes(&liste , ev.ip) == -1){// si l'ajout échoue, on affiche un message d'erreur et on libère la mémoire
                        fprintf(stderr, "Erreur: impossible d'ajouter l'IP %s\n", ev.ip);
                        fclose(out);// on ferme le fichier
                        free(liste.data);// on libère la mémoire allouée pour le tableau dynamique
                        return 1;
                    }
                }
        }
    }
    
    // Trie la liste des IP par nombre d'échecs décroissant
    qsort(liste.data, liste.taille, sizeof(struct IP), comparer);


    // Affiche toutes les IP et indique celles qui dépassent le seuil.
    for(int i = 0 ; i < liste.taille ; i++){
        printf("%s : %d echec(s), %d succes\n",
               liste.data[i].ip, liste.data[i].compteur, liste.data[i].succes);
        if(liste.data[i].compteur >= seuil){
            printf("  seuil atteint (%d)\n", seuil);
        }
    }


    free(liste.data);// libère la mémoire allouée pour le tableau dynamique

    fclose(out);
}
