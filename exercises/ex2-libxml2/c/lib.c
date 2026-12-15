/*
 * lib.c -- Simplified XPath/XPointer node and namespace handling.
 *
 * Models libxml2's XPath/XPointer engine with namespace nodes as
 * synthetic allocations owned by node-sets, and XPointer range
 * endpoints that reference them.
 *
 * Preserves original naming: xmlNs, xmlNode, xmlXPathObject,
 * xmlXPathNodeSet, xmlXPtrNewRange, xmlXPathNodeSetFreeNs, etc.
 */

#ifndef LIB_C
#define LIB_C

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/*  Core types -- simplified from libxml2's libxml/tree.h & xpath.h   */
/* ------------------------------------------------------------------ */

typedef unsigned char xmlChar;

typedef enum {
    XML_ELEMENT_NODE       = 1,
    XML_NAMESPACE_DECL     = 18
} xmlElementType;

/* Simplified xmlNs -- namespace declaration node */
typedef struct _xmlNs {
    struct _xmlNs *next;
    xmlElementType type;
    xmlChar       *href;
    xmlChar       *prefix;
} xmlNs, *xmlNsPtr;

/* Simplified xmlNode */
typedef struct _xmlNode {
    void          *_private;
    xmlElementType type;
    char          *name;
    struct _xmlNode *children;
    struct _xmlNode *next;
    xmlNsPtr       ns;
    xmlNsPtr       nsDef;
} xmlNode, *xmlNodePtr;

/* XPath object types */
typedef enum {
    XPATH_NODESET  = 1,
    XPATH_POINT    = 5,
    XPATH_RANGE    = 6
} xmlXPathObjectType;

/* Simplified xmlNodeSet -- owns namespace node copies */
typedef struct _xmlNodeSet {
    int        nodeNr;
    int        nodeMax;
    xmlNodePtr *nodeTab;
} xmlNodeSet, *xmlNodeSetPtr;

/* Simplified xmlXPathObject -- used for XPointer ranges and node-sets */
typedef struct _xmlXPathObject {
    xmlXPathObjectType type;
    xmlNodeSetPtr      nodesetval;
    void              *user;
    void              *user2;
    int                index;
    int                index2;
} xmlXPathObject, *xmlXPathObjectPtr;

/* ------------------------------------------------------------------ */
/*  Internal helpers                                                   */
/* ------------------------------------------------------------------ */

static xmlChar *xmlStrdup(const char *str) {
    if (!str) return NULL;
    size_t len = strlen(str) + 1;
    xmlChar *dup = (xmlChar *)malloc(len);
    if (dup) memcpy(dup, str, len);
    return dup;
}

/* ------------------------------------------------------------------ */
/*  xmlXPathNodeSetDupNs -- allocate a synthetic namespace copy        */
/* ------------------------------------------------------------------ */

static xmlNodePtr
xmlXPathNodeSetDupNs(xmlNodePtr node, xmlNsPtr ns) {
    xmlNsPtr cur;

    if ((ns == NULL) || (ns->type != XML_NAMESPACE_DECL))
        return NULL;
    if ((node == NULL) || (node->type == XML_NAMESPACE_DECL))
        return (xmlNodePtr)ns;

    cur = (xmlNsPtr)malloc(sizeof(xmlNs));
    if (cur == NULL) return NULL;
    memset(cur, 0, sizeof(xmlNs));
    cur->type = XML_NAMESPACE_DECL;
    if (ns->href != NULL)
        cur->href = xmlStrdup((const char *)ns->href);
    if (ns->prefix != NULL)
        cur->prefix = xmlStrdup((const char *)ns->prefix);
    cur->next = (xmlNsPtr)node;
    return (xmlNodePtr)cur;
}

/* ------------------------------------------------------------------ */
/*  xmlXPathNodeSetFreeNs -- free a synthetic namespace copy           */
/* ------------------------------------------------------------------ */

void
xmlXPathNodeSetFreeNs(xmlNsPtr ns) {
    if ((ns == NULL) || (ns->type != XML_NAMESPACE_DECL))
        return;

    if ((ns->next != NULL) && (ns->next->type != XML_NAMESPACE_DECL)) {
        if (ns->href != NULL)
            free(ns->href);
        if (ns->prefix != NULL)
            free(ns->prefix);
        free(ns);
    }
}

/* ------------------------------------------------------------------ */
/*  xmlXPathNodeSetCreate / Add / Free -- node-set management          */
/* ------------------------------------------------------------------ */

#define XML_NODESET_DEFAULT 10

xmlNodeSetPtr
xmlXPathNodeSetCreate(xmlNodePtr val) {
    xmlNodeSetPtr ret = (xmlNodeSetPtr)malloc(sizeof(xmlNodeSet));
    if (ret == NULL) return NULL;
    memset(ret, 0, sizeof(xmlNodeSet));
    if (val != NULL) {
        ret->nodeTab = (xmlNodePtr *)malloc(XML_NODESET_DEFAULT * sizeof(xmlNodePtr));
        if (ret->nodeTab == NULL) { free(ret); return NULL; }
        memset(ret->nodeTab, 0, XML_NODESET_DEFAULT * sizeof(xmlNodePtr));
        ret->nodeMax = XML_NODESET_DEFAULT;
        if (val->type == XML_NAMESPACE_DECL) {
            xmlNsPtr ns = (xmlNsPtr)val;
            ret->nodeTab[ret->nodeNr++] =
                xmlXPathNodeSetDupNs((xmlNodePtr)ns->next, ns);
        } else {
            ret->nodeTab[ret->nodeNr++] = val;
        }
    }
    return ret;
}

int
xmlXPathNodeSetAddNs(xmlNodeSetPtr cur, xmlNodePtr node, xmlNsPtr ns) {
    if ((cur == NULL) || (ns == NULL) || (ns->type != XML_NAMESPACE_DECL))
        return -1;
    if (cur->nodeNr >= cur->nodeMax) {
        int newMax = cur->nodeMax * 2;
        xmlNodePtr *tmp = (xmlNodePtr *)realloc(cur->nodeTab,
                                                newMax * sizeof(xmlNodePtr));
        if (tmp == NULL) return -1;
        cur->nodeTab = tmp;
        cur->nodeMax = newMax;
    }
    cur->nodeTab[cur->nodeNr++] = xmlXPathNodeSetDupNs(node, ns);
    return 0;
}

void
xmlXPathFreeNodeSet(xmlNodeSetPtr obj) {
    int i;
    if (obj == NULL) return;
    if (obj->nodeTab != NULL) {
        for (i = 0; i < obj->nodeNr; i++) {
            xmlNodePtr node = obj->nodeTab[i];
            if (node != NULL && node->type == XML_NAMESPACE_DECL)
                xmlXPathNodeSetFreeNs((xmlNsPtr)node);
        }
        free(obj->nodeTab);
    }
    free(obj);
}

/* ------------------------------------------------------------------ */
/*  xmlXPathFreeObject -- free an XPath/XPointer object                */
/* ------------------------------------------------------------------ */

void
xmlXPathFreeObject(xmlXPathObjectPtr obj) {
    if (obj == NULL) return;
    if (obj->type == XPATH_NODESET && obj->nodesetval != NULL)
        xmlXPathFreeNodeSet(obj->nodesetval);
    free(obj);
}

/* ------------------------------------------------------------------ */
/*  xmlXPtrNewRange -- create a new XPointer range object              */
/*  Stores start/end node pointers directly in the range.             */
/* ------------------------------------------------------------------ */

xmlXPathObjectPtr
xmlXPtrNewRange(xmlNodePtr start, int startindex,
                xmlNodePtr end, int endindex) {
    xmlXPathObjectPtr ret;

    if (start == NULL)
        return NULL;
    if (end == NULL)
        return NULL;
    if (startindex < 0)
        return NULL;
    if (endindex < 0)
        return NULL;

    ret = (xmlXPathObjectPtr)malloc(sizeof(xmlXPathObject));
    if (ret == NULL) return NULL;
    memset(ret, 0, sizeof(xmlXPathObject));
    ret->type  = XPATH_RANGE;
    ret->user  = start;
    ret->index = startindex;
    ret->user2 = end;
    ret->index2 = endindex;
    return ret;
}

/* ------------------------------------------------------------------ */
/*  xmlXPtrNewRangeNodeObject -- create range from node and object     */
/* ------------------------------------------------------------------ */

xmlXPathObjectPtr
xmlXPtrNewRangeNodeObject(xmlNodePtr start, xmlXPathObjectPtr end) {
    xmlXPathObjectPtr ret;

    if (start == NULL) return NULL;
    if (end == NULL) return NULL;

    switch (end->type) {
        case XPATH_POINT:
        case XPATH_RANGE:
            break;
        case XPATH_NODESET:
            if (end->nodesetval->nodeNr <= 0) return NULL;
            break;
        default:
            return NULL;
    }

    ret = (xmlXPathObjectPtr)malloc(sizeof(xmlXPathObject));
    if (ret == NULL) return NULL;
    memset(ret, 0, sizeof(xmlXPathObject));
    ret->type  = XPATH_RANGE;
    ret->user  = start;
    ret->index = -1;
    switch (end->type) {
        case XPATH_POINT:
            ret->user2  = end->user;
            ret->index2 = end->index;
            break;
        case XPATH_RANGE:
            ret->user2  = end->user2;
            ret->index2 = end->index2;
            break;
        case XPATH_NODESET:
            ret->user2 = end->nodesetval->nodeTab[end->nodesetval->nodeNr - 1];
            ret->index2 = -1;
            break;
        default:
            free(ret);
            return NULL;
    }
    return ret;
}

/* ------------------------------------------------------------------ */
/*  API: build a document tree with namespaces                         */
/* ------------------------------------------------------------------ */

xmlNsPtr
xmlNewNs(xmlNodePtr node, const char *href, const char *prefix) {
    xmlNsPtr cur = (xmlNsPtr)malloc(sizeof(xmlNs));
    if (cur == NULL) return NULL;
    memset(cur, 0, sizeof(xmlNs));
    cur->type   = XML_NAMESPACE_DECL;
    cur->href   = xmlStrdup(href);
    cur->prefix = xmlStrdup(prefix);
    if (node != NULL) {
        cur->next = node->nsDef;
        node->nsDef = cur;
    }
    return cur;
}

xmlNodePtr
xmlNewNode(xmlNsPtr ns, const char *name) {
    xmlNodePtr cur = (xmlNodePtr)malloc(sizeof(xmlNode));
    if (cur == NULL) return NULL;
    memset(cur, 0, sizeof(xmlNode));
    cur->type = XML_ELEMENT_NODE;
    cur->name = strdup(name);
    cur->ns   = ns;
    return cur;
}

/* ------------------------------------------------------------------ */
/*  Read namespace data from a range endpoint                          */
/* ------------------------------------------------------------------ */

const char *
xmlXPtrRangeGetNsHref(xmlXPathObjectPtr range, int which) {
    xmlNodePtr node;
    if (range == NULL) return NULL;
    node = (xmlNodePtr)(which == 0 ? range->user : range->user2);
    if (node == NULL) return NULL;
    if (node->type == XML_NAMESPACE_DECL) {
        xmlNsPtr ns = (xmlNsPtr)node;
        return (const char *)ns->href;
    }
    return node->name;
}

/* ------------------------------------------------------------------ */
/*  Cleanup helpers                                                    */
/* ------------------------------------------------------------------ */

void xmlFreeNsList(xmlNsPtr ns) {
    xmlNsPtr next;
    while (ns) {
        next = ns->next;
        if (ns->href) free(ns->href);
        if (ns->prefix) free(ns->prefix);
        free(ns);
        ns = next;
    }
}

void xmlFreeNode(xmlNodePtr node) {
    if (node == NULL) return;
    if (node->name) free(node->name);
    if (node->nsDef) xmlFreeNsList(node->nsDef);
    free(node);
}

#endif /* LIB_C */
