/* =================================================================
   ACADÊMICO · Sistema de Cadastro de Alunos
   JavaScript moderno (ES6+) — organizado em seções:
   1. Estado e constantes
   2. Persistência (database.json + localStorage)
   3. Utilitários reutilizáveis (máscaras, validações, helpers)
   4. Autenticação (login / logout)
   5. Renderização da listagem
   6. Busca em tempo real
   7. Cadastro / Edição (modal de aluno)
   8. Exclusão (confirmação)
   9. Toasts (notificações)
   10. Inicialização
   ================================================================= */

'use strict';

/* ===================== 1. ESTADO E CONSTANTES =================== */

// Chaves usadas no localStorage (persistência local do navegador)
const CHAVE_ALUNOS     = 'academico.alunos';
const CHAVE_SESSAO     = 'academico.sessao';
const CHAVE_TENTATIVAS = 'academico.login.tentativas';   // contador persistente
const CHAVE_BLOQUEIO   = 'academico.login.bloqueadoAte'; // timestamp do bloqueio

/* Parâmetros de segurança (camada demonstrativa).
   IMPORTANTE: como tudo roda no navegador, estas proteções desencorajam
   ataques casuais, mas NÃO substituem um backend real. Veja o comentário
   no topo da função tratarLogin(). */
const MAX_TENTATIVAS   = 5;        // tentativas de login antes do bloqueio
const TEMPO_BLOQUEIO   = 30_000;   // 30s de bloqueio após estourar o limite
const TEMPO_INATIVIDADE = 10 * 60 * 1000; // 10 min -> logout automático

// Estado em memória da aplicação
const estado = {
  usuarios: [],   // credenciais de login (vindas do database.json)
  alunos: [],     // lista de alunos exibida/manipulada
  termoBusca: '', // texto atual da pesquisa
};

/* Dados padrão embutidos: usados como semente quando o database.json
   não pode ser carregado via fetch (ex.: ao abrir o index.html
   diretamente pelo file:// sem servidor local). Mantém o sistema
   funcional em qualquer cenário. */
const DADOS_PADRAO = {
  usuarios: [
    // senhaHash é o SHA-256 da senha; o texto puro nunca é guardado.
    // 240be5... = "admin123"
    { usuario: 'admin', senhaHash: '240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9', nome: 'Administrador' },
  ],
  alunos: [
    { id: 'a1', nome: 'Maria Eduarda Silva', matricula: '2026001', cpf: '123.456.789-09', nascimento: '2009-03-14', serie: '1ª série EM', turma: 'A', email: 'maria.silva@escola.com', telefone: '(41) 99812-3344', responsavel: 'João Pedro Silva (pai)' },
    { id: 'a2', nome: 'Lucas Fernandes Costa', matricula: '2026002', cpf: '987.654.321-00', nascimento: '2008-11-02', serie: '2ª série EM', turma: 'B', email: 'lucas.costa@escola.com', telefone: '(41) 99700-1122', responsavel: 'Ana Costa (mãe)' },
    { id: 'a3', nome: 'Beatriz Almeida Rocha', matricula: '2026003', cpf: '111.444.777-35', nascimento: '2010-07-21', serie: '9º ano', turma: 'A', email: 'beatriz.rocha@escola.com', telefone: '(41) 99655-8090', responsavel: 'Carlos Rocha (pai)' },
  ],
};

/* ========================= ATALHOS DOM ========================= */
// Helpers curtos para selecionar elementos (reutilizáveis)
const $  = (seletor, escopo = document) => escopo.querySelector(seletor);
const $$ = (seletor, escopo = document) => [...escopo.querySelectorAll(seletor)];

/* ====================== 2. PERSISTÊNCIA ======================= */

/**
 * Carrega os dados iniciais.
 * Ordem de prioridade:
 *   1. localStorage (alterações já salvas pelo usuário)
 *   2. database.json (via fetch)
 *   3. DADOS_PADRAO (fallback embutido)
 */
async function carregarDados() {
  // Tenta sempre ler o database.json para obter as credenciais de login.
  let baseJson = null;
  try {
    const resposta = await fetch('database.json');
    if (resposta.ok) baseJson = await resposta.json();
  } catch (_erro) {
    // Silencioso: fetch pode falhar em file:// — usaremos o fallback.
  }

  const base = baseJson || DADOS_PADRAO;
  estado.usuarios = base.usuarios || DADOS_PADRAO.usuarios;

  // Alunos: o localStorage tem prioridade sobre a semente do JSON.
  const salvos = lerAlunosLocais();
  estado.alunos = salvos !== null ? salvos : (base.alunos || []);

  // Garante que a semente fique persistida no primeiro acesso.
  if (salvos === null) salvarAlunosLocais();
}

/** Lê os alunos salvos no localStorage. Retorna null se não houver nada. */
function lerAlunosLocais() {
  try {
    const bruto = localStorage.getItem(CHAVE_ALUNOS);
    return bruto ? JSON.parse(bruto) : null;
  } catch (_erro) {
    return null;
  }
}

/** Persiste a lista de alunos no localStorage (formato espelhado ao JSON). */
function salvarAlunosLocais() {
  try {
    localStorage.setItem(CHAVE_ALUNOS, JSON.stringify(estado.alunos));
  } catch (_erro) {
    notificar('Não foi possível salvar localmente.', 'error');
  }
}

/* =================== 3. UTILITÁRIOS / HELPERS ================== */

/** Gera um id único simples para novos alunos. */
const gerarId = () => 'a' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);

/**
 * SHA-256 puro em JavaScript (sem dependências externas).
 * Usado para nunca comparar/guardar senhas em texto puro.
 * Funciona em qualquer navegador, inclusive abrindo via file://
 * (não depende de crypto.subtle, que exige contexto seguro).
 * @param {string} ascii texto a ser convertido em hash
 * @returns {string} hash hexadecimal de 64 caracteres
 */
function sha256(ascii) {
  const rightRotate = (value, amount) => (value >>> amount) | (value << (32 - amount));
  const mathPow = Math.pow, maxWord = mathPow(2, 32);
  let result = '';
  const words = [];
  const asciiBitLength = ascii.length * 8;
  let hash = sha256.h = sha256.h || [];
  const k = sha256.k = sha256.k || [];
  let primeCounter = k.length;
  const isComposite = {};
  for (let candidate = 2; primeCounter < 64; candidate++) {
    if (!isComposite[candidate]) {
      for (let i = 0; i < 313; i += candidate) isComposite[i] = candidate;
      hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
      k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
    }
  }
  ascii += '\x80';
  while (ascii.length % 64 - 56) ascii += '\x00';
  for (let i = 0; i < ascii.length; i++) {
    const j = ascii.charCodeAt(i);
    if (j >> 8) return; // apenas caracteres ASCII
    words[i >> 2] |= j << ((3 - i) % 4) * 8;
  }
  words[words.length] = (asciiBitLength / maxWord) | 0;
  words[words.length] = asciiBitLength;
  for (let j = 0; j < words.length;) {
    const w = words.slice(j, j += 16);
    const oldHash = hash;
    hash = hash.slice(0, 8);
    for (let i = 0; i < 64; i++) {
      const w15 = w[i - 15], w2 = w[i - 2];
      const a = hash[0], e = hash[4];
      const temp1 = hash[7]
        + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25))
        + ((e & hash[5]) ^ (~e & hash[6])) + k[i]
        + (w[i] = i < 16 ? w[i] : (
            w[i - 16]
            + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3))
            + w[i - 7]
            + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))
          ) | 0);
      const temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22))
        + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
      hash = [(temp1 + temp2) | 0].concat(hash);
      hash[4] = (hash[4] + temp1) | 0;
    }
    for (let i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
  }
  for (let i = 0; i < 8; i++) {
    for (let j = 3; j + 1; j--) {
      const b = (hash[i] >> (j * 8)) & 255;
      result += ((b < 16) ? 0 : '') + b.toString(16);
    }
  }
  return result;
}

/** Remove tudo que não for dígito. */
const apenasNumeros = (texto) => (texto || '').replace(/\D/g, '');

/** Retorna as iniciais de um nome (para o avatar). */
function iniciais(nome) {
  const partes = (nome || '').trim().split(/\s+/);
  const primeira = partes[0]?.[0] || '?';
  const ultima = partes.length > 1 ? partes[partes.length - 1][0] : '';
  return (primeira + ultima).toUpperCase();
}

/** Escapa HTML para evitar injeção ao montar a tabela. */
function escapar(texto) {
  const div = document.createElement('div');
  div.textContent = texto ?? '';
  return div.innerHTML;
}

/** Formata data ISO (AAAA-MM-DD) para o padrão brasileiro (DD/MM/AAAA). */
function formatarData(iso) {
  if (!iso) return '—';
  const [ano, mes, dia] = iso.split('-');
  return `${dia}/${mes}/${ano}`;
}

/* ----------------------- Máscaras de entrada ------------------- */

/** Aplica máscara de CPF: 000.000.000-00 */
function mascararCPF(valor) {
  return apenasNumeros(valor)
    .slice(0, 11)
    .replace(/(\d{3})(\d)/, '$1.$2')
    .replace(/(\d{3})(\d)/, '$1.$2')
    .replace(/(\d{3})(\d{1,2})$/, '$1-$2');
}

/** Aplica máscara de telefone: (00) 00000-0000 */
function mascararTelefone(valor) {
  const n = apenasNumeros(valor).slice(0, 11);
  if (n.length <= 10) {
    return n.replace(/(\d{2})(\d)/, '($1) $2').replace(/(\d{4})(\d)/, '$1-$2');
  }
  return n.replace(/(\d{2})(\d)/, '($1) $2').replace(/(\d{5})(\d)/, '$1-$2');
}

/* ----------------------- Validações --------------------------- */

/** Valida CPF de verdade (dígitos verificadores). */
function cpfValido(cpf) {
  const n = apenasNumeros(cpf);
  if (n.length !== 11 || /^(\d)\1{10}$/.test(n)) return false;

  const calcularDigito = (base, pesoInicial) => {
    let soma = 0;
    for (let i = 0; i < base.length; i++) {
      soma += parseInt(base[i], 10) * (pesoInicial - i);
    }
    const resto = (soma * 10) % 11;
    return resto === 10 ? 0 : resto;
  };

  const d1 = calcularDigito(n.slice(0, 9), 10);
  const d2 = calcularDigito(n.slice(0, 10), 11);
  return d1 === parseInt(n[9], 10) && d2 === parseInt(n[10], 10);
}

/** Valida formato de e-mail. */
const emailValido = (email) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);

/** Valida telefone com 10 ou 11 dígitos. */
const telefoneValido = (tel) => [10, 11].includes(apenasNumeros(tel).length);

/* =================== 4. AUTENTICAÇÃO ========================== */

const telaLogin = $('#tela-login');
const telaApp   = $('#app');

// Temporizador de inatividade
let timerInatividade = null;

/* --- Rate limit persistente (sobrevive ao F5 / recarregar a página) ---
   Guarda contador e horário de bloqueio no localStorage. Continua sendo
   contornável por quem edita o código (limite do client-side), mas fecha
   o furo óbvio de "recarregar a página zera o bloqueio". */
const lerTentativas    = () => parseInt(localStorage.getItem(CHAVE_TENTATIVAS) || '0', 10);
const salvarTentativas = (n) => localStorage.setItem(CHAVE_TENTATIVAS, String(n));
const lerBloqueio      = () => parseInt(localStorage.getItem(CHAVE_BLOQUEIO) || '0', 10);
const salvarBloqueio   = (ts) => localStorage.setItem(CHAVE_BLOQUEIO, String(ts));
const limparBloqueio   = () => {
  localStorage.removeItem(CHAVE_TENTATIVAS);
  localStorage.removeItem(CHAVE_BLOQUEIO);
};

/** Exibe/oculta as telas conforme o estado de login. */
function mostrarApp(usuario) {
  telaLogin.hidden = true;
  telaApp.hidden = false;
  $('#navbar-nome').textContent = usuario.nome;
  $('#navbar-avatar').textContent = iniciais(usuario.nome);
  iniciarMonitorInatividade();
  renderizarAlunos();
}

/**
 * Trata o envio do formulário de login.
 *
 * ATENÇÃO (segurança): esta verificação roda no navegador, então é
 * inerentemente contornável por quem controla a máquina. As camadas
 * abaixo (hash de senha, bloqueio por tentativas) elevam o nível e
 * removem a senha em texto puro, mas só um BACKEND oferece autenticação
 * de verdade. Aqui a senha digitada é convertida em hash e comparada
 * com o hash do database.json — nunca comparamos texto puro.
 */
async function tratarLogin(evento) {
  evento.preventDefault();
  const feedback = $('#login-feedback');

  // 1) Verifica bloqueio temporário por excesso de tentativas (persistente)
  const agora = Date.now();
  const bloqueadoAte = lerBloqueio();
  if (agora < bloqueadoAte) {
    const segundos = Math.ceil((bloqueadoAte - agora) / 1000);
    feedback.textContent = `Muitas tentativas. Tente novamente em ${segundos}s.`;
    return;
  }

  const usuario = $('#login-usuario').value.trim();
  const senha = $('#login-senha').value;

  // 2) Validação básica dos campos
  let ok = true;
  ok = validarCampo('#login-usuario', !!usuario, 'Informe o usuário.') && ok;
  ok = validarCampo('#login-senha', !!senha, 'Informe a senha.') && ok;
  if (!ok) return;

  // 3) Compara o HASH da senha digitada com o hash armazenado
  const hashDigitado = sha256(senha);
  const encontrado = estado.usuarios.find(
    (u) => u.usuario === usuario && u.senhaHash === hashDigitado
  );

  if (!encontrado) {
    const tentativas = lerTentativas() + 1;
    salvarTentativas(tentativas);
    const restantes = MAX_TENTATIVAS - tentativas;

    if (tentativas >= MAX_TENTATIVAS) {
      salvarBloqueio(Date.now() + TEMPO_BLOQUEIO);
      salvarTentativas(0);
      feedback.textContent = `Acesso bloqueado por ${TEMPO_BLOQUEIO / 1000}s após várias tentativas.`;
    } else {
      feedback.textContent = `Usuário ou senha incorretos. (${restantes} tentativa(s) restante(s))`;
    }
    return;
  }

  // 4) Sucesso: zera contadores/bloqueio e entra
  limparBloqueio();
  feedback.textContent = '';
  sessionStorage.setItem(CHAVE_SESSAO, JSON.stringify({ usuario: encontrado.usuario, nome: encontrado.nome }));
  mostrarApp(encontrado);
  notificar(`Bem-vindo, ${encontrado.nome.split(' ')[0]}!`, 'success');
}

/** Encerra a sessão e volta para o login. */
function sair() {
  sessionStorage.removeItem(CHAVE_SESSAO);
  pararMonitorInatividade();
  telaApp.hidden = true;
  telaLogin.hidden = false;
  $('#form-login').reset();
  $('#login-feedback').textContent = '';
}

/** Restaura a sessão se o usuário já estava logado nesta aba. */
function restaurarSessao() {
  try {
    const bruto = sessionStorage.getItem(CHAVE_SESSAO);
    if (!bruto) return;
    const { usuario } = JSON.parse(bruto);
    const encontrado = estado.usuarios.find((u) => u.usuario === usuario);
    if (encontrado) mostrarApp(encontrado);
  } catch (_erro) { /* ignora sessão inválida */ }
}

/* --------- Logout automático por inatividade (segurança) --------- */

/** Reinicia a contagem de inatividade a cada interação do usuário. */
function reiniciarInatividade() {
  clearTimeout(timerInatividade);
  timerInatividade = setTimeout(() => {
    notificar('Sessão encerrada por inatividade.', 'info');
    sair();
  }, TEMPO_INATIVIDADE);
}

/** Passa a monitorar cliques e teclas para detectar inatividade. */
function iniciarMonitorInatividade() {
  ['click', 'keydown', 'mousemove', 'touchstart'].forEach((evt) =>
    document.addEventListener(evt, reiniciarInatividade, { passive: true })
  );
  reiniciarInatividade();
}

/** Para de monitorar a inatividade (no logout). */
function pararMonitorInatividade() {
  clearTimeout(timerInatividade);
  ['click', 'keydown', 'mousemove', 'touchstart'].forEach((evt) =>
    document.removeEventListener(evt, reiniciarInatividade)
  );
}

/* =================== 5. RENDERIZAÇÃO DA LISTA ================= */

const corpoTabela = $('#lista-alunos');
const estadoVazio = $('#estado-vazio');

/** Retorna os alunos filtrados pelo termo de busca atual. */
function alunosFiltrados() {
  const termo = estado.termoBusca.trim().toLowerCase();
  if (!termo) return estado.alunos;

  return estado.alunos.filter((a) => {
    const alvo = [a.nome, a.matricula, a.cpf, a.serie, a.turma, a.email, a.responsavel]
      .join(' ')
      .toLowerCase();
    return alvo.includes(termo);
  });
}

/** Monta o HTML de uma única linha da tabela. */
function linhaAluno(a) {
  return `
    <tr data-id="${a.id}">
      <td class="cell-aluno-td">
        <div class="cell-aluno">
          <span class="avatar">${escapar(iniciais(a.nome))}</span>
          <div class="cell-aluno__info">
            <span class="cell-aluno__nome">${escapar(a.nome)}</span>
            <span class="cell-aluno__sub">${escapar(a.email)}</span>
          </div>
        </div>
      </td>
      <td data-rotulo="Matrícula" class="mono">${escapar(a.matricula)}</td>
      <td data-rotulo="CPF" class="mono">${escapar(a.cpf)}</td>
      <td data-rotulo="Série / Turma"><span class="tag">${escapar(a.serie)} · ${escapar(a.turma)}</span></td>
      <td data-rotulo="Telefone" class="mono">${escapar(a.telefone)}</td>
      <td data-rotulo="Ações" class="row-actions-td">
        <div class="row-actions">
          <button class="icon-btn" data-acao="editar" data-id="${a.id}" aria-label="Editar ${escapar(a.nome)}" title="Editar">
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M12 20h9" /><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z" />
            </svg>
          </button>
          <button class="icon-btn icon-btn--danger" data-acao="excluir" data-id="${a.id}" aria-label="Excluir ${escapar(a.nome)}" title="Excluir">
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M3 6h18M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
              <path d="M10 11v6M14 11v6" />
            </svg>
          </button>
        </div>
      </td>
    </tr>`;
}

/** Renderiza a tabela inteira a partir do estado atual. */
function renderizarAlunos() {
  const lista = alunosFiltrados();

  // Atualiza o contador total (sempre o total real, não o filtrado)
  $('#contador-alunos').textContent = estado.alunos.length;

  // Texto auxiliar de resultado da busca
  const resultado = $('#resultado-busca');
  if (estado.termoBusca.trim()) {
    resultado.textContent = `${lista.length} resultado(s)`;
  } else {
    resultado.textContent = '';
  }

  // Estado vazio x lista preenchida
  if (lista.length === 0) {
    corpoTabela.innerHTML = '';
    estadoVazio.hidden = false;
    $('#estado-vazio-texto').textContent = estado.termoBusca.trim()
      ? 'Nenhum aluno corresponde à sua busca.'
      : 'Comece cadastrando o primeiro aluno da escola.';
  } else {
    estadoVazio.hidden = true;
    corpoTabela.innerHTML = lista.map(linhaAluno).join('');
  }
}

/* =================== 6. BUSCA EM TEMPO REAL =================== */

function tratarBusca(evento) {
  estado.termoBusca = evento.target.value;
  $('#btn-limpar-busca').hidden = !estado.termoBusca;
  renderizarAlunos();
}

function limparBusca() {
  estado.termoBusca = '';
  $('#campo-busca').value = '';
  $('#btn-limpar-busca').hidden = true;
  renderizarAlunos();
  $('#campo-busca').focus();
}

/* =============== 7. CADASTRO / EDIÇÃO (MODAL) ================= */

const modalAluno = $('#modal-aluno');
const formAluno  = $('#form-aluno');

/** Abre o modal em modo "novo" (sem dados). */
function abrirNovoAluno() {
  formAluno.reset();
  $('#aluno-id').value = '';
  $('#modal-titulo').textContent = 'Novo aluno';
  $('#btn-salvar').textContent = 'Cadastrar aluno';
  limparErros(formAluno);
  abrirModal(modalAluno);
  $('#aluno-nome').focus();
}

/** Abre o modal em modo "edição", preenchendo com os dados do aluno. */
function abrirEdicaoAluno(id) {
  const aluno = estado.alunos.find((a) => a.id === id);
  if (!aluno) return;

  $('#aluno-id').value = aluno.id;
  $('#aluno-nome').value = aluno.nome;
  $('#aluno-matricula').value = aluno.matricula;
  $('#aluno-cpf').value = aluno.cpf;
  $('#aluno-nascimento').value = aluno.nascimento;
  $('#aluno-serie').value = aluno.serie;
  $('#aluno-turma').value = aluno.turma;
  $('#aluno-email').value = aluno.email;
  $('#aluno-telefone').value = aluno.telefone;
  $('#aluno-responsavel').value = aluno.responsavel;

  $('#modal-titulo').textContent = 'Editar aluno';
  $('#btn-salvar').textContent = 'Salvar alterações';
  limparErros(formAluno);
  abrirModal(modalAluno);
  $('#aluno-nome').focus();
}

/** Valida todos os campos do formulário de aluno. Retorna true se válido. */
function validarFormularioAluno(dados, idAtual) {
  let ok = true;

  ok = validarCampo('#aluno-nome', dados.nome.length >= 3, 'Informe o nome completo.') && ok;

  // Matrícula obrigatória e única
  const matriculaUnica = !estado.alunos.some(
    (a) => a.matricula === dados.matricula && a.id !== idAtual
  );
  ok = validarCampo('#aluno-matricula', !!dados.matricula, 'Informe a matrícula.') && ok;
  if (dados.matricula) {
    ok = validarCampo('#aluno-matricula', matriculaUnica, 'Esta matrícula já está em uso.') && ok;
  }

  ok = validarCampo('#aluno-cpf', cpfValido(dados.cpf), 'CPF inválido.') && ok;
  ok = validarCampo('#aluno-nascimento', !!dados.nascimento, 'Informe a data de nascimento.') && ok;
  ok = validarCampo('#aluno-serie', !!dados.serie, 'Selecione a série.') && ok;
  ok = validarCampo('#aluno-turma', !!dados.turma, 'Informe a turma.') && ok;
  ok = validarCampo('#aluno-email', emailValido(dados.email), 'E-mail inválido.') && ok;
  ok = validarCampo('#aluno-telefone', telefoneValido(dados.telefone), 'Telefone inválido.') && ok;
  ok = validarCampo('#aluno-responsavel', dados.responsavel.length >= 3, 'Informe o responsável.') && ok;

  return ok;
}

/** Trata o envio do formulário (cria ou atualiza). */
function salvarAluno(evento) {
  evento.preventDefault();

  const id = $('#aluno-id').value;
  const dados = {
    nome: $('#aluno-nome').value.trim(),
    matricula: $('#aluno-matricula').value.trim(),
    cpf: $('#aluno-cpf').value.trim(),
    nascimento: $('#aluno-nascimento').value,
    serie: $('#aluno-serie').value,
    turma: $('#aluno-turma').value.trim().toUpperCase(),
    email: $('#aluno-email').value.trim(),
    telefone: $('#aluno-telefone').value.trim(),
    responsavel: $('#aluno-responsavel').value.trim(),
  };

  if (!validarFormularioAluno(dados, id)) return;

  if (id) {
    // Edição: substitui os dados mantendo o mesmo id
    const indice = estado.alunos.findIndex((a) => a.id === id);
    estado.alunos[indice] = { id, ...dados };
    notificar('Aluno atualizado com sucesso.', 'success');
  } else {
    // Novo cadastro
    estado.alunos.unshift({ id: gerarId(), ...dados });
    notificar('Aluno cadastrado com sucesso.', 'success');
  }

  salvarAlunosLocais();
  fecharModal(modalAluno);
  renderizarAlunos();
}

/* ==================== 8. EXCLUSÃO (CONFIRMAR) ================= */

const modalExcluir = $('#modal-excluir');
let idParaExcluir = null;

/** Abre o modal de confirmação de exclusão. */
function pedirExclusao(id) {
  const aluno = estado.alunos.find((a) => a.id === id);
  if (!aluno) return;
  idParaExcluir = id;
  $('#excluir-nome').textContent = aluno.nome;
  abrirModal(modalExcluir);
}

/** Confirma e remove o aluno definitivamente. */
function confirmarExclusao() {
  if (!idParaExcluir) return;
  estado.alunos = estado.alunos.filter((a) => a.id !== idParaExcluir);
  salvarAlunosLocais();
  fecharModal(modalExcluir);
  renderizarAlunos();
  notificar('Aluno excluído.', 'info');
  idParaExcluir = null;
}

/* ====================== HELPERS DE MODAL ====================== */

function abrirModal(modal) {
  modal.classList.add('is-open');
  modal.setAttribute('aria-hidden', 'false');
  document.body.style.overflow = 'hidden';
}

function fecharModal(modal) {
  modal.classList.remove('is-open');
  modal.setAttribute('aria-hidden', 'true');
  document.body.style.overflow = '';
}

/* ================= VALIDAÇÃO VISUAL DE CAMPOS ================= */

/**
 * Marca um campo como válido/inválido e exibe a mensagem de erro.
 * @returns {boolean} a própria condição recebida.
 */
function validarCampo(seletor, condicao, mensagem) {
  const campo = $(seletor);
  const erro = $(`[data-erro-de="${campo.id}"]`);

  if (condicao) {
    campo.classList.remove('is-invalid');
    if (erro) { erro.textContent = ''; erro.classList.remove('is-visible'); }
  } else {
    campo.classList.add('is-invalid');
    if (erro) { erro.textContent = mensagem; erro.classList.add('is-visible'); }
  }
  return condicao;
}

/** Limpa todos os estados de erro de um formulário. */
function limparErros(form) {
  $$('.field__input', form).forEach((c) => c.classList.remove('is-invalid'));
  $$('.field__error', form).forEach((e) => { e.textContent = ''; e.classList.remove('is-visible'); });
}

/* ======================== 9. TOASTS ========================== */

const ICONES_TOAST = {
  success: '<path d="M20 6 9 17l-5-5" />',
  error:   '<path d="M18 6 6 18M6 6l12 12" />',
  info:    '<circle cx="12" cy="12" r="9" /><path d="M12 8h.01M11 12h1v4h1" />',
};

/** Exibe uma notificação temporária no canto da tela. */
function notificar(mensagem, tipo = 'info') {
  const container = $('#toasts');
  const toast = document.createElement('div');
  toast.className = `toast toast--${tipo}`;
  toast.innerHTML = `
    <span class="toast__icon">
      <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        ${ICONES_TOAST[tipo] || ICONES_TOAST.info}
      </svg>
    </span>
    <span>${escapar(mensagem)}</span>`;
  container.appendChild(toast);

  // Remove automaticamente após 3,2s com animação de saída
  setTimeout(() => {
    toast.classList.add('is-out');
    toast.addEventListener('animationend', () => toast.remove(), { once: true });
  }, 3200);
}

/* ==================== 10. INICIALIZAÇÃO ====================== */

/** Conecta todos os eventos da interface. */
function registrarEventos() {
  // Login
  $('#form-login').addEventListener('submit', tratarLogin);
  $('#btn-sair').addEventListener('click', sair);

  // Mostrar/ocultar senha
  $('#btn-ver-senha').addEventListener('click', (e) => {
    const input = $('#login-senha');
    const visivel = input.type === 'text';
    input.type = visivel ? 'password' : 'text';
    e.currentTarget.setAttribute('aria-label', visivel ? 'Mostrar senha' : 'Ocultar senha');
  });

  // Busca
  $('#campo-busca').addEventListener('input', tratarBusca);
  $('#btn-limpar-busca').addEventListener('click', limparBusca);

  // Abrir modal de novo aluno
  $('#btn-novo-aluno').addEventListener('click', abrirNovoAluno);

  // Formulário de aluno
  formAluno.addEventListener('submit', salvarAluno);

  // Máscaras nos campos de CPF e telefone (digitação em tempo real)
  $('#aluno-cpf').addEventListener('input', (e) => { e.target.value = mascararCPF(e.target.value); });
  $('#aluno-telefone').addEventListener('input', (e) => { e.target.value = mascararTelefone(e.target.value); });
  $('#aluno-matricula').addEventListener('input', (e) => { e.target.value = apenasNumeros(e.target.value); });

  // Ações na tabela (delegação de eventos: editar / excluir)
  corpoTabela.addEventListener('click', (e) => {
    const botao = e.target.closest('[data-acao]');
    if (!botao) return;
    const { acao, id } = botao.dataset;
    if (acao === 'editar') abrirEdicaoAluno(id);
    if (acao === 'excluir') pedirExclusao(id);
  });

  // Confirmação de exclusão
  $('#btn-confirmar-exclusao').addEventListener('click', confirmarExclusao);

  // Fechar modais (botões com data-* e clique no overlay)
  $$('[data-fechar-modal]').forEach((el) => el.addEventListener('click', () => fecharModal(modalAluno)));
  $$('[data-fechar-confirm]').forEach((el) => el.addEventListener('click', () => fecharModal(modalExcluir)));

  // Tecla ESC fecha qualquer modal aberto
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (modalAluno.classList.contains('is-open')) fecharModal(modalAluno);
    if (modalExcluir.classList.contains('is-open')) fecharModal(modalExcluir);
  });
}

/** Ponto de entrada da aplicação. */
async function iniciar() {
  registrarEventos();
  await carregarDados();
  restaurarSessao(); // entra direto se já houver sessão ativa nesta aba
}

// Dispara quando o DOM estiver pronto.
document.addEventListener('DOMContentLoaded', iniciar);
