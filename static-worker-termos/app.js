/**
 * App Helper Script - Portal de Transparência & Termos de Serviço
 * Aplicativo: "Esse App ou Site é Seguro" (br.com.esseappsiteeseguro.app)
 * Desenvolvedor: Jeovane Guimarães Araujo (JG Araújo)
 */

document.addEventListener('DOMContentLoaded', () => {
    // Destacar o link ativo na navegação baseado na URL atual
    const currentPath = window.location.pathname.split('/').pop() || 'index.html';
    const navLinks = document.querySelectorAll('nav a');

    navLinks.forEach(link => {
        const href = link.getAttribute('href');
        if (href === currentPath || (currentPath === '' && href === 'index.html')) {
            link.classList.add('active');
        }
    });

    // Função de cópia rápida para e-mail de contato
    const emailLinks = document.querySelectorAll('a[href^="mailto:"]');
    emailLinks.forEach(link => {
        link.addEventListener('click', (e) => {
            console.log('Contato oficial selecionado: esseappousiteseguro@gmail.com');
        });
    });
});
