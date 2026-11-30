---
title: "AI Backdoors, Botnets, and Cloud Keys: This Week in Cybersecurity"
date: 2026-11-30
summary: "This week's cybersecurity news covers hidden AI backdoors, a greedy botnet leveraging Android TV boxes, a critical breach exposing AWS keys, and a serious OAuth2 flaw in RabbitMQ."
tags: ["ai-security", "botnet", "cloud-security", "data-breach", "vulnerability", "weekly"]
draft: false
heroImage: "images/blog/2026-11-30-weekly-cyber-news.svg"
---

Another week, another deluge of cybersecurity news. It's been a busy one, with some pretty interesting developments that highlight the evolving threat landscape, especially around AI and cloud infrastructure. Let's dig in.

## Weight2Shell: Backdoors in AI Models Activating on Specific Hardware

This is a fascinating and somewhat terrifying development. Researchers have detailed "Weight2Shell," a technique that allows an AI model, despite loading identical weights, to behave differently depending on the underlying hardware it's running on. CertiK's demonstration shows how this can subvert the fundamental assumption that identical weights mean identical model behavior.

**My Take:** From a blue-team perspective, this introduces a whole new layer of supply chain risk for AI deployments. We're already struggling with validating software integrity; now we need to worry about hardware-specific triggers for malicious AI model behavior? This means traditional integrity checks on model weights might not be enough. We'll need to explore hardware-level attestation and robust runtime monitoring for AI systems. It's a reminder that as we increasingly rely on AI, the attack surface expands in unpredictable ways. This isn't just about data poisoning anymore; it's about physical hardware influencing algorithmic trust.

## GreedyRat Botnet: Hijacking Android TV Boxes for Bandwidth Sales

XLab, QiAnXin's threat research team, uncovered the GreedyRat botnet, which has been quietly hijacking cheap Android TV boxes for years. The attackers install legitimate bandwidth-sharing apps like Pawns.app and Honeygain, essentially turning the compromised devices into cash cows by selling the owners' internet bandwidth.

**My Take:** This is a classic example of threat actors leveraging low-cost, insecure consumer devices for illicit gains. From a sysadmin perspective, while Android TV boxes aren't typically enterprise assets, the principle applies: any unmanaged, internet-connected device on your network is a potential weak point. For home users, this highlights the dangers of connecting cheap, unpatched IoT devices. For organizations, it's a good reminder to secure guest networks, implement strong network segmentation, and consider IoT security as part of your overall strategy, especially if you have any "bring-your-own-device" policies that might inadvertently introduce such devices. And always, always be skeptical of free things – even if it's "free" money for sharing bandwidth.

## easyDNS Breach Exposes Customer AWS Keys and Mail Password Hashes

A significant breach at easyDNS, a Canadian domain registrar and DNS provider, has exposed customer AWS keys, contact data, and easyMail password hashes. The company identified an unauthorized login to its own AWS account, coinciding with customer reports of unauthorized use of their stored keys.

**My Take:** This is a huge red flag. Storing customer AWS keys in plain sight or with weak protection is inexcusable. For any organization, this underscores the critical importance of secure credential management. Never store sensitive API keys directly in a registrar or any third-party service without extreme caution, and certainly never without strong encryption. Always use IAM roles with least privilege, short-lived credentials where possible, and robust multi-factor authentication. If you're an easyDNS customer, rotate those AWS keys immediately and change any easyMail passwords (and any other services where you might have reused them). This breach highlights why we constantly preach about not storing secrets with third parties unless absolutely necessary, and even then, using cloud provider-native roles/integrations instead of static keys.

## Critical RabbitMQ OAuth2 Flaw Grants Admin Access Without Credentials

A critical vulnerability (GHSA-cfvg-5q96-8mhm) has been disclosed in the RabbitMQ message broker. This flaw allows attackers to mint privileged access tokens without credentials on deployments using the management plugin's OAuth2 login, simply by reaching the management port. Fixed releases (4.4.1 and 4.3.8) have been available since November 16.

**My Take:** This is a serious vulnerability for any organization running RabbitMQ with the management plugin and OAuth2. The ability to gain administrative access without credentials is a clear path to full system compromise. If you're running RabbitMQ, patch immediately to versions 4.4.1 or 4.3.8. Beyond patching, ensure your RabbitMQ management interface is not exposed to the public internet. It should ideally be behind a firewall, accessible only from trusted internal networks or via a secure jump host. This is a prime example of why secure configuration and network segmentation are just as crucial as patching.

## ThreatBook Kills Open-Source CyberStrikeAI After Abuse

ThreatBook, a Chinese cybersecurity company, has abruptly discontinued the open-source version of its AI penetration testing platform, CyberStrikeAI, after it was abused by threat actors to automate attacks. The project and related resources have been permanently removed from platforms like GitHub.

**My Take:** This is a classic "good intentions, bad outcomes" scenario. While open-sourcing tools to help defenders is often beneficial, powerful offensive tools, even those designed for ethical hacking, can quickly be co-opted by malicious actors. It highlights the dual-use nature of many cybersecurity tools and the ethical dilemma faced by developers of such platforms. From a defensive standpoint, this is a reminder that threat actors are constantly looking for ways to automate and scale their operations. We should expect more AI-driven attacks, and our defenses need to evolve accordingly. It also reinforces the need for strong endpoint detection and response (EDR) and security information and event management (SIEM) to detect automated malicious activity, regardless of the tools used.

## Weekly Recap: 1Password Breach, iPhone Attacks, Drupal Exploits, and Encryption Backdoor Battle

The Hacker News provided a recap covering a range of ongoing threats, from a 1Password breach (which was clarified to be an incident *at* 1Password's third-party vendor, not 1Password itself directly), iPhone attacks, Drupal exploits, and the perpetual debate around encryption backdoors. The key takeaway is the increasing sophistication of phishing, social engineering, and supply chain attacks.

**My Take:** This recap really hits home the ongoing challenges we face. The 1Password incident (even if indirect) reminds us of supply chain risk – even the most secure services can be impacted by their vendors. iPhone attacks show that no platform is immune, and Drupal exploits highlight the constant need for vigilant patching and secure coding practices for web applications. The encryption backdoor debate is a societal issue, but from a security perspective, backdoors inevitably weaken security for everyone. It's a reminder that our job as defenders is never static. We need continuous awareness training, robust patching cycles, strong identity and access management, and layered security controls to stay ahead.

That's it for this week's roundup. Stay safe out there, keep those patches coming, and always think before you click!

Juan Rodriguez,
IT Systems Administrator & Cybersecurity Specialist