#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "decla.h"

/*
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
*/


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
int ajouter_echec(struct Liste *l, const char *ip)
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


int ajouter_succes(struct Liste *l, const char *ip)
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


int comparer(const void *a, const void *b){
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





int analyser_ligne(const char *ligne, struct Evenement *ev){
    
    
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

