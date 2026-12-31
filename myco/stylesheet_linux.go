// Use one controlled XSLT 1.0 stylesheet with text-only substitutions.
// Publication delivery serves these bytes and RSS, never the transformed HTML.
package myco

import "encoding/xml"

const stylesheet = `<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
 xmlns:m="urn:libmyco:1" exclude-result-prefixes="m">
<xsl:output method="html" encoding="UTF-8"/>
<xsl:template match="/rss/channel">
<html lang="en"><head><title><xsl:value-of select="title"/></title>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<style>body{max-width:44rem;margin:auto;padding:1rem;font:1.1rem/1.55 sans-serif;overflow-wrap:anywhere}aside{padding:1rem;border:1px solid}article{border-top:1px solid}p{white-space:pre-wrap}</style>
</head><body>
<aside>This publication is part of Myco. Use a Myco client to follow this feed and help peers find each other while connected. You can share public copies.
<xsl:if test="m:invitation"><p><xsl:value-of select="m:invitation"/></p></xsl:if>
<a href="https://github.com/cjtrowbridge/libmyco" rel="noreferrer">Project on GitHub (external)</a></aside>
<h1><xsl:value-of select="title"/></h1>
<p><xsl:value-of select="description"/></p>
<p>Revision <xsl:value-of select="m:revision"/> · <xsl:value-of select="pubDate"/> · <a href="feed.xml">RSS</a></p>
<xsl:if test="m:tox"><p>Tox ID <xsl:value-of select="m:tox"/></p></xsl:if>
<xsl:for-each select="m:profile"><p><a href="/ipns/{.}/"><xsl:value-of select="."/></a></p></xsl:for-each>
<xsl:for-each select="item"><article id="post-{position()}">
<h2><a href="#post-{position()}"><xsl:choose><xsl:when test="title"><xsl:value-of select="title"/></xsl:when>
<xsl:otherwise><xsl:value-of select="guid"/></xsl:otherwise></xsl:choose></a></h2>
<p><xsl:value-of select="description"/></p>
<xsl:if test="enclosure"><p>Attachment <xsl:value-of select="enclosure/@url"/></p></xsl:if>
</article></xsl:for-each>
</body></html></xsl:template></xsl:stylesheet>`

var styleCID = blockID(rawCodec, []byte(stylesheet))
var styleName = "feed-" + styleCID + ".xsl"
var feedPrefix = xml.Header + `<?xml-stylesheet type="text/xsl" href="` + styleName + `"?>` + "\n"
