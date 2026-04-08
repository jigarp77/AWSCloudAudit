// CloudAudit Pro — Jenkins Pipeline
// Supports: scheduled weekly audit, manual dispatch, and triggered scans

pipeline {
    agent {
        docker {
            image 'python:3.11-slim'
            args '-v /var/run/docker.sock:/var/run/docker.sock'
        }
    }

    parameters {
        choice(
            name: 'MODULES',
            choices: ['all', 'security', 'cost', 'access', 'health', 'network', 'data_protection'],
            description: 'Which modules to run'
        )
        string(
            name: 'ACCOUNTS',
            defaultValue: '',
            description: 'Comma-separated account IDs to scan (empty = all from config)'
        )
        choice(
            name: 'SEVERITY_THRESHOLD',
            choices: ['all', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
            description: 'Minimum severity to include in reports'
        )
        booleanParam(
            name: 'ENABLE_AI',
            defaultValue: false,
            description: 'Enable AI analysis (requires ANTHROPIC_API_KEY secret)'
        )
        booleanParam(
            name: 'DRY_RUN',
            defaultValue: false,
            description: 'Dry run — show scope without scanning'
        )
    }

    environment {
        AWS_DEFAULT_REGION = 'us-east-1'
        CLOUDAUDIT_TRIGGER = 'jenkins'
        ANTHROPIC_API_KEY  = credentials('anthropic-api-key')
        JIRA_API_TOKEN     = credentials('jira-api-token')
    }

    options {
        timeout(time: 3, unit: 'HOURS')
        buildDiscarder(logRotator(numToKeepStr: '30'))
        ansiColor('xterm')
    }

    triggers {
        // Run every Tuesday at 6:00 AM
        cron('0 6 * * 2')
    }

    stages {
        stage('Setup') {
            steps {
                script {
                    echo "CloudAudit Pro — Run: ${env.BUILD_NUMBER}"
                    echo "Branch: ${env.BRANCH_NAME ?: 'main'}"
                }
                sh '''
                    pip install --quiet -r requirements.txt
                    pip install --quiet -e .
                '''
            }
        }

        stage('Validate') {
            steps {
                withAWS(credentials: 'aws-audit-role', region: 'us-east-1') {
                    sh '''
                        cloudaudit validate --quick
                    '''
                }
            }
        }

        stage('Scan') {
            when {
                not { expression { params.DRY_RUN } }
            }
            steps {
                withAWS(credentials: 'aws-audit-role', region: 'us-east-1') {
                    script {
                        def moduleFlag   = params.MODULES != 'all' ? "--module ${params.MODULES}" : ''
                        def accountFlags = params.ACCOUNTS ? params.ACCOUNTS.split(',').collect{"--account ${it.trim()}"}.join(' ') : ''
                        def sevFlag      = params.SEVERITY_THRESHOLD != 'all' ? "--severity ${params.SEVERITY_THRESHOLD}" : ''
                        def aiFlag       = params.ENABLE_AI ? '--ai' : '--no-ai'

                        sh """
                            cloudaudit scan \\
                                ${moduleFlag} \\
                                ${accountFlags} \\
                                ${sevFlag} \\
                                ${aiFlag} \\
                                --skip-preflight
                        """
                    }
                }
            }
        }

        stage('Dry Run Preview') {
            when {
                expression { params.DRY_RUN }
            }
            steps {
                withAWS(credentials: 'aws-audit-role', region: 'us-east-1') {
                    sh 'cloudaudit scan --dry-run'
                }
            }
        }
    }

    post {
        always {
            // Archive all reports as Jenkins artifacts
            archiveArtifacts(
                artifacts: 'output/**/*,runs/**/*.json',
                allowEmptyArchive: true,
                fingerprint: true,
            )

            // Publish HTML report to Jenkins
            publishHTML(target: [
                allowMissing:       true,
                alwaysLinkToLastBuild: true,
                keepAll:            true,
                reportDir:          'output',
                reportFiles:        '*.html',
                reportName:         'CloudAudit Report',
                reportTitles:       'CloudAudit Pro',
            ])
        }

        failure {
            slackSend(
                channel: '#aws-audit',
                color:   'danger',
                message: "❌ CloudAudit Pro scan FAILED on build #${env.BUILD_NUMBER}. Check: ${env.BUILD_URL}",
            )
        }

        unstable {
            slackSend(
                channel: '#aws-audit',
                color:   'warning',
                message: "⚠️ CloudAudit Pro: Critical findings detected on build #${env.BUILD_NUMBER}. Review: ${env.BUILD_URL}",
            )
        }

        success {
            script {
                // Send completion notification (Slack webhook is handled by the tool itself)
                echo "CloudAudit Pro completed successfully. Reports archived."
            }
        }

        cleanup {
            cleanWs()
        }
    }
}
