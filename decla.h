
#ifndef DECLA_H
#define DECLA_H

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

int ajouter_echec(struct Liste *l, const char *ip);
int ajouter_succes(struct Liste *l, const char *ip);
int comparer(const void *a, const void *b);
int analyser_ligne(const char *ligne, struct Evenement *ev);

#endif
